package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sshloktiwarii/mcpguard/internal/redact"
)

// DefaultMaxFrameBytes bounds individual JSON-RPC/SSE frames and HTTP bodies (10 MiB).
const DefaultMaxFrameBytes = 10 * 1024 * 1024

// DefaultMaxTrackedIDs bounds the correlated id->method map size.
const DefaultMaxTrackedIDs = 4096

// ErrFrameTooLarge is returned when a frame exceeds the configured byte limit.
var ErrFrameTooLarge = errors.New("frame exceeds maximum allowed size")

// DriftError signals that a tools/list frame failed mcp.lock verification.
type DriftError struct {
	Message string
}

func (e *DriftError) Error() string {
	return "LOCK VIOLATION: " + e.Message
}

// Frame represents a single JSON-RPC frame flowing through a transport.
type Frame struct {
	Data      []byte
	IsClient  bool
	Timestamp time.Time
}

// FrameObserver receives read-only copies of frames off the hot path.
type FrameObserver interface {
	ObserveFrame(frame Frame)
}

// FrameGate inspects frames inline before they are forwarded.
// Returning reject writes reject to the client without forwarding forward upstream.
// Returning err fails closed and stops the transport.
type FrameGate interface {
	GateFrame(frame Frame) (forward []byte, reject []byte, err error)
}

// Transport abstracts an MCP stdio or HTTP/SSE transport.
type Transport interface {
	Start(ctx context.Context) error
	Frames() <-chan Frame
	Write(data []byte) (int, error)
	Close() error
	Err() error
	Done() <-chan struct{}
}

// Command abstracts subprocess execution for unit testing.
type Command interface {
	Start() error
	Wait() error
	StdinPipe() (io.WriteCloser, error)
	StdoutPipe() (io.Reader, error)
	StderrPipe() (io.Reader, error)
	Process() Process
}

// Process abstracts OS process control.
type Process interface {
	Kill() error
	Signal(sig os.Signal) error
}

// RealCommand wraps exec.Cmd.
type RealCommand struct {
	Cmd *exec.Cmd
}

func (r *RealCommand) Start() error                       { return r.Cmd.Start() }
func (r *RealCommand) Wait() error                        { return r.Cmd.Wait() }
func (r *RealCommand) StdinPipe() (io.WriteCloser, error) { return r.Cmd.StdinPipe() }
func (r *RealCommand) StdoutPipe() (io.Reader, error)     { return r.Cmd.StdoutPipe() }
func (r *RealCommand) StderrPipe() (io.Reader, error)     { return r.Cmd.StderrPipe() }
func (r *RealCommand) Process() Process {
	if r.Cmd.Process == nil {
		return nil
	}
	return &realProcess{r.Cmd.Process}
}

type realProcess struct{ *os.Process }

func (r *realProcess) Kill() error                { return r.Process.Kill() }
func (r *realProcess) Signal(sig os.Signal) error { return r.Process.Signal(sig) }

// Option configures StdioTransport or SSETransport.
type Option func(*config)

type config struct {
	clientOut     io.Writer
	stderrOut     io.Writer
	gate          FrameGate
	observers     []FrameObserver
	redactor      *redact.Redactor
	maxFrameBytes int
	emitFrames    bool
}

func defaultConfig() config {
	return config{
		stderrOut:     os.Stderr,
		redactor:      redact.NewRedactor(),
		maxFrameBytes: DefaultMaxFrameBytes,
		emitFrames:    true,
	}
}

// WithClientOut sets the destination writer for allowed server->client frames and synthesized errors.
func WithClientOut(w io.Writer) Option {
	return func(c *config) { c.clientOut = w }
}

// WithStderrOut sets the destination writer for redacted child stderr lines.
func WithStderrOut(w io.Writer) Option {
	return func(c *config) { c.stderrOut = w }
}

// WithGate installs an inline FrameGate executed before forwarding frames.
func WithGate(g FrameGate) Option {
	return func(c *config) { c.gate = g }
}

// WithObservers attaches read-only FrameObservers invoked on the tee goroutine.
func WithObservers(obs ...FrameObserver) Option {
	return func(c *config) { c.observers = append(c.observers, obs...) }
}

// WithRedactor overrides the default redactor used for traces and child stderr.
func WithRedactor(r *redact.Redactor) Option {
	return func(c *config) {
		if r != nil {
			c.redactor = r
		}
	}
}

// WithMaxFrameBytes sets the maximum allowed single frame size in bytes.
func WithMaxFrameBytes(n int) Option {
	return func(c *config) {
		if n > 0 {
			c.maxFrameBytes = n
		}
	}
}

// WithFrameChannel controls whether frames are emitted onto Frames().
func WithFrameChannel(enabled bool) Option {
	return func(c *config) { c.emitFrames = enabled }
}

type StdioTransport struct {
	cmd         Command
	stdin       io.WriteCloser
	stdout      io.Reader
	stderr      io.Reader
	clientOut   *LockedWriter
	stderrOut   *LockedWriter
	traceWriter *LockedWriter
	gate        FrameGate
	observers   []FrameObserver
	redactor    *redact.Redactor
	maxBytes    int
	emitFrames  bool

	frames     chan Frame
	teeFrames  chan Frame
	framesDone chan struct{}
	done       chan struct{}

	writeMu  sync.Mutex
	closedMu sync.RWMutex
	closed   bool
	errMu    sync.Mutex
	fatalErr error

	once    sync.Once
	prodWG  sync.WaitGroup
	teeWG   sync.WaitGroup
	dropped atomic.Uint64
}

// NewStdioTransport creates a stdio transport.
func NewStdioTransport(cmd Command, traceWriter io.Writer, opts ...Option) *StdioTransport {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &StdioTransport{
		cmd:         cmd,
		clientOut:   NewLockedWriter(cfg.clientOut),
		stderrOut:   NewLockedWriter(cfg.stderrOut),
		traceWriter: NewLockedWriter(traceWriter),
		gate:        cfg.gate,
		observers:   cfg.observers,
		redactor:    cfg.redactor,
		maxBytes:    cfg.maxFrameBytes,
		emitFrames:  cfg.emitFrames,
		frames:      make(chan Frame, 100),
		teeFrames:   make(chan Frame, 1024),
		framesDone:  make(chan struct{}),
		done:        make(chan struct{}),
	}
}

func (t *StdioTransport) setErr(err error) {
	if err == nil {
		return
	}
	t.errMu.Lock()
	if t.fatalErr == nil {
		t.fatalErr = err
	}
	t.errMu.Unlock()
}

// Err returns the first fatal transport or policy error encountered.
func (t *StdioTransport) Err() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.fatalErr
}

// Done is closed when the server stdout stream ends or fails closed.
func (t *StdioTransport) Done() <-chan struct{} {
	return t.done
}

// Start opens pipes, launches the subprocess, and begins streaming.
func (t *StdioTransport) Start(_ context.Context) error {
	var err error
	t.stdin, err = t.cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	t.stdout, err = t.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	t.stderr, err = t.cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}
	if err := t.cmd.Start(); err != nil {
		return fmt.Errorf("start command: %w", err)
	}

	t.teeWG.Add(1)
	go t.teeLoop()

	t.prodWG.Add(2)
	go t.readLoop()
	go t.readStderr()

	return nil
}

// DroppedFrames returns the number of tee frames dropped due to a slow observer or trace writer.
func (t *StdioTransport) DroppedFrames() uint64 {
	return t.dropped.Load()
}

func (t *StdioTransport) sendTee(frame Frame) {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return
	}
	select {
	case t.teeFrames <- frame:
	default:
		t.dropped.Add(1)
	}
	t.closedMu.RUnlock()
}

// Write gates and forwards client->server JSON-RPC bytes to subprocess stdin.
func (t *StdioTransport) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	trimmed := bytes.TrimRight(cp, "\r\n")
	if len(trimmed) > 0 {
		frame := Frame{Data: trimmed, IsClient: true, Timestamp: time.Now()}
		t.sendTee(frame)

		if t.gate != nil {
			forward, reject, err := t.gate.GateFrame(frame)
			if err != nil {
				t.setErr(err)
				return 0, err
			}
			if len(reject) > 0 {
				_ = writeFrameLine(t.clientOut, reject)
				t.sendTee(Frame{Data: append([]byte(nil), reject...), IsClient: false, Timestamp: time.Now()})
			}
			if len(forward) == 0 {
				return len(data), nil
			}
			cp = append(append([]byte(nil), forward...), '\n')
		}
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.stdin == nil {
		return 0, io.ErrClosedPipe
	}
	if _, err := t.stdin.Write(cp); err != nil {
		return 0, err
	}
	return len(data), nil
}

// Frames returns the read-only frame channel.
func (t *StdioTransport) Frames() <-chan Frame {
	return t.frames
}

// CloseStdin closes the subprocess stdin pipe so piped clients allow the server to flush final responses.
func (t *StdioTransport) CloseStdin() error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.stdin == nil {
		return nil
	}
	err := t.stdin.Close()
	t.stdin = nil
	return err
}

// Close stops producers before closing teeFrames, preventing send-on-closed-channel panics.
func (t *StdioTransport) Close() error {
	var waitErr error
	t.once.Do(func() {
		t.closedMu.Lock()
		t.closed = true
		t.closedMu.Unlock()

		close(t.framesDone)

		t.writeMu.Lock()
		if t.stdin != nil {
			_ = t.stdin.Close()
			t.stdin = nil
		}
		t.writeMu.Unlock()
		if proc := t.cmd.Process(); proc != nil && t.Err() != nil {
			_ = proc.Kill()
		}

		t.prodWG.Wait()
		close(t.teeFrames)
		t.teeWG.Wait()
		close(t.frames)

		waitErr = t.cmd.Wait()
		if waitErr != nil && t.Err() == nil {
			t.setErr(waitErr)
		}
	})
	if t.Err() != nil {
		return t.Err()
	}
	return waitErr
}

func (t *StdioTransport) readLoop() {
	defer t.prodWG.Done()
	defer close(t.done)

	reader := bufio.NewReaderSize(t.stdout, 64*1024)
	for {
		line, err := ReadLineBounded(reader, t.maxBytes)
		if len(line) > 0 {
			cp := make([]byte, len(line))
			copy(cp, line)
			frame := Frame{Data: cp, IsClient: false, Timestamp: time.Now()}
			out := cp
			if t.gate != nil {
				fwd, _, gateErr := t.gate.GateFrame(frame)
				if gateErr != nil {
					t.sendTee(frame)
					t.setErr(gateErr)
					if proc := t.cmd.Process(); proc != nil {
						_ = proc.Kill()
					}
					return
				}
				out = fwd
			}
			t.sendTee(Frame{Data: out, IsClient: false, Timestamp: frame.Timestamp})

			if len(out) > 0 {
				if writeErr := writeFrameLine(t.clientOut, out); writeErr != nil {
					t.setErr(writeErr)
					return
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.setErr(err)
			}
			return
		}
	}
}

func (t *StdioTransport) readStderr() {
	defer t.prodWG.Done()
	reader := bufio.NewReaderSize(t.stderr, 16*1024)
	for {
		line, err := ReadLineBounded(reader, t.maxBytes)
		if len(line) > 0 && t.stderrOut != nil {
			redacted := t.redactor.Redact(line)
			_ = writeFrameLine(t.stderrOut, redacted)
		}
		if err != nil {
			if errors.Is(err, ErrFrameTooLarge) && t.stderrOut != nil {
				_ = writeFrameLine(t.stderrOut, []byte("[mcpguard] truncated oversized stderr line"))
			}
			return
		}
	}
}

func (t *StdioTransport) teeLoop() {
	defer t.teeWG.Done()
	for frame := range t.teeFrames {
		writeTrace(t.traceWriter, t.redactor, frame.Data)
		for _, obs := range t.observers {
			obs.ObserveFrame(frame)
		}
		if t.emitFrames {
			select {
			case t.frames <- frame:
			case <-t.framesDone:
			}
		}
	}
}
