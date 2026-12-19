package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/sshloktiwarii/mcpguard/internal/filter"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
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

func (r *realProcess) Kill() error                  { return r.Process.Kill() }
func (r *realProcess) Signal(sig os.Signal) error   { return r.Process.Signal(sig) }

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

// LockedWriter serializes writes to an io.Writer across goroutines.
type LockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewLockedWriter wraps w with a mutex.
func NewLockedWriter(w io.Writer) *LockedWriter {
	if w == nil {
		return nil
	}
	return &LockedWriter{w: w}
}

// Write serializes writes to the underlying writer.
func (lw *LockedWriter) Write(p []byte) (int, error) {
	if lw == nil || lw.w == nil {
		return len(p), nil
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

// ReadLineBounded reads one line ending in '\n' (or EOF) without buffering past maxBytes.
func ReadLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > maxBytes {
			return nil, ErrFrameTooLarge
		}
		if len(frag) > 0 {
			out = append(out, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(out) == 0 {
				return nil, io.EOF
			}
			break
		}
		return nil, err
	}
	return bytes.TrimRight(out, "\r\n"), nil
}

// IDTracker correlates JSON-RPC request IDs to method names with a bounded FIFO map.
type IDTracker struct {
	mu    sync.Mutex
	max   int
	order []string
	m     map[string]string
}

// NewIDTracker creates a bounded IDTracker.
func NewIDTracker(maxEntries int) *IDTracker {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTrackedIDs
	}
	return &IDTracker{
		max: maxEntries,
		m:   make(map[string]string),
	}
}

func canonicalID(raw interface{}) (string, bool) {
	if raw == nil {
		return "", false
	}
	switch v := raw.(type) {
	case json.Number:
		return "n:" + v.String(), true
	case string:
		return "s:" + v, true
	case float64:
		b, _ := json.Marshal(v)
		return "n:" + string(b), true
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return "j:" + string(b), true
	}
}

func decodeJSONWithNumbers(data []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// Record tracks outbound request id->method mappings (single objects or batches).
func (tr *IDTracker) Record(data []byte) {
	v, err := decodeJSONWithNumbers(data)
	if err != nil {
		return
	}
	switch msg := v.(type) {
	case map[string]interface{}:
		tr.recordOne(msg)
	case []interface{}:
		for _, item := range msg {
			if obj, ok := item.(map[string]interface{}); ok {
				tr.recordOne(obj)
			}
		}
	}
}

func (tr *IDTracker) recordOne(obj map[string]interface{}) {
	method, ok := obj["method"].(string)
	if !ok || method == "" {
		return
	}
	idKey, ok := canonicalID(obj["id"])
	if !ok {
		return
	}

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if _, exists := tr.m[idKey]; !exists {
		if len(tr.order) >= tr.max {
			oldest := tr.order[0]
			tr.order = tr.order[1:]
			delete(tr.m, oldest)
		}
		tr.order = append(tr.order, idKey)
	}
	tr.m[idKey] = method
}

// Pop returns and removes the correlated method for a JSON-RPC response id.
func (tr *IDTracker) Pop(rawID interface{}) (string, bool) {
	idKey, ok := canonicalID(rawID)
	if !ok {
		return "", false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	method, exists := tr.m[idKey]
	if exists {
		delete(tr.m, idKey)
	}
	return method, exists
}

// PolicyGate correlates id->method, verifies mcp.lock on tools/list, and enforces --allow on both tools/list and tools/call.
type PolicyGate struct {
	tracker      *IDTracker
	lockMgr      *lock.LockManager
	explicitLock bool
	allowlist    []string
}

// NewPolicyGate builds an inline policy gate. When explicitLock is false and mcp.lock does not exist,
// tools/list passes lock checks while still enforcing allowlist filtering.
func NewPolicyGate(lockMgr *lock.LockManager, explicitLock bool, allowlist []string) *PolicyGate {
	return &PolicyGate{
		tracker:      NewIDTracker(DefaultMaxTrackedIDs),
		lockMgr:      lockMgr,
		explicitLock: explicitLock,
		allowlist:    allowlist,
	}
}

// GateFrame enforces allowlist and lockfile policies inline.
func (g *PolicyGate) GateFrame(frame Frame) (forward []byte, reject []byte, err error) {
	if frame.IsClient {
		return g.gateClient(frame.Data)
	}
	return g.gateServer(frame.Data)
}

func (g *PolicyGate) gateClient(data []byte) ([]byte, []byte, error) {
	v, err := decodeJSONWithNumbers(data)
	if err != nil {
		return data, nil, nil
	}

	switch msg := v.(type) {
	case map[string]interface{}:
		if resp := g.checkToolCall(msg); resp != nil {
			return nil, resp, nil
		}
		g.tracker.recordOne(msg)
		return data, nil, nil
	case []interface{}:
		var allowed []interface{}
		var rejected []interface{}
		for _, item := range msg {
			obj, ok := item.(map[string]interface{})
			if !ok {
				allowed = append(allowed, item)
				continue
			}
			if resp := g.checkToolCall(obj); resp != nil {
				var errObj interface{}
				if json.Unmarshal(resp, &errObj) == nil {
					rejected = append(rejected, errObj)
				}
				continue
			}
			g.tracker.recordOne(obj)
			allowed = append(allowed, obj)
		}
		if len(rejected) == 0 {
			return data, nil, nil
		}
		var fwd []byte
		if len(allowed) > 0 {
			fwd, err = json.Marshal(allowed)
			if err != nil {
				return nil, nil, err
			}
		}
		rej, err := json.Marshal(rejected)
		if err != nil {
			return nil, nil, err
		}
		return fwd, rej, nil
	default:
		return data, nil, nil
	}
}

func (g *PolicyGate) checkToolCall(obj map[string]interface{}) []byte {
	if len(g.allowlist) == 0 {
		return nil
	}
	method, _ := obj["method"].(string)
	if method != "tools/call" {
		return nil
	}
	params, _ := obj["params"].(map[string]interface{})
	name, _ := params["name"].(string)
	if filter.IsAllowed(name, g.allowlist) {
		return nil
	}
	id := obj["id"]
	if id == nil {
		return nil
	}
	return jsonRPCError(id, -32602, fmt.Sprintf("tool %q blocked by mcpguard --allow policy", name))
}

func (g *PolicyGate) gateServer(data []byte) ([]byte, []byte, error) {
	v, err := decodeJSONWithNumbers(data)
	if err != nil {
		return data, nil, nil
	}

	switch msg := v.(type) {
	case map[string]interface{}:
		out, err := g.gateServerOne(data, msg)
		return out, nil, err
	case []interface{}:
		outArr := make([]interface{}, 0, len(msg))
		changed := false
		for _, item := range msg {
			obj, ok := item.(map[string]interface{})
			if !ok {
				outArr = append(outArr, item)
				continue
			}
			rawItem, err := json.Marshal(obj)
			if err != nil {
				return nil, nil, err
			}
			gated, err := g.gateServerOne(rawItem, obj)
			if err != nil {
				return nil, nil, err
			}
			if !bytes.Equal(gated, rawItem) {
				changed = true
			}
			var decoded interface{}
			if err := json.Unmarshal(gated, &decoded); err != nil {
				return nil, nil, err
			}
			outArr = append(outArr, decoded)
		}
		if !changed {
			return data, nil, nil
		}
		out, err := json.Marshal(outArr)
		return out, nil, err
	default:
		return data, nil, nil
	}
}

func (g *PolicyGate) gateServerOne(raw []byte, obj map[string]interface{}) ([]byte, error) {
	if _, hasMethod := obj["method"]; hasMethod {
		return raw, nil
	}
	id, hasID := obj["id"]
	if !hasID || id == nil {
		return raw, nil
	}
	method, tracked := g.tracker.Pop(id)
	if !tracked || method != "tools/list" {
		return raw, nil
	}
	if _, hasResult := obj["result"]; !hasResult {
		return raw, nil
	}

	// Verify against mcp.lock before filtering so the upstream server's full tool set is checked.
	if g.lockMgr != nil {
		shouldVerify := g.explicitLock
		if !shouldVerify {
			if _, statErr := os.Stat(g.lockMgr.Path()); statErr == nil {
				shouldVerify = true
			}
		}
		if shouldVerify {
			res, err := g.lockMgr.VerifyDetailed(raw)
			if err != nil {
				return nil, &DriftError{Message: err.Error()}
			}
			if !res.Passed {
				return nil, &DriftError{Message: res.Message}
			}
		}
	}

	if len(g.allowlist) > 0 {
		filtered, err := filter.FilterTools(raw, g.allowlist)
		if err != nil {
			return nil, fmt.Errorf("filter tools/list: %w", err)
		}
		return filtered, nil
	}
	return raw, nil
}

func jsonRPCError(id interface{}, code int, message string) []byte {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

// writeTrace writes one redacted JSONL line to lw.
func writeTrace(lw *LockedWriter, r *redact.Redactor, data []byte) {
	if lw == nil || len(data) == 0 {
		return
	}
	redacted := r.Redact(data)
	if len(redacted) == 0 {
		return
	}
	line := make([]byte, len(redacted)+1)
	copy(line, redacted)
	line[len(redacted)] = '\n'
	_, _ = lw.Write(line)
}

func writeFrameLine(lw *LockedWriter, data []byte) error {
	if lw == nil || len(data) == 0 {
		return nil
	}
	buf := make([]byte, len(data)+1)
	copy(buf, data)
	buf[len(data)] = '\n'
	_, err := lw.Write(buf)
	return err
}

// StdioTransport transparently proxies stdio JSON-RPC with inline policy gating and async read-only teeing.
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

	once   sync.Once
	prodWG sync.WaitGroup
	teeWG  sync.WaitGroup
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
		teeFrames:   make(chan Frame, 100),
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

func (t *StdioTransport) sendTee(frame Frame) {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return
	}
	t.teeFrames <- frame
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
			t.sendTee(frame)

			out := cp
			if t.gate != nil {
				fwd, _, gateErr := t.gate.GateFrame(frame)
				if gateErr != nil {
					t.setErr(gateErr)
					if proc := t.cmd.Process(); proc != nil {
						_ = proc.Kill()
					}
					return
				}
				out = fwd
			}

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

// SSETransport handles legacy SSE and Streamable HTTP MCP servers with inline policy gating.
type SSETransport struct {
	client      *http.Client
	url         *url.URL
	postURL     *url.URL
	sessionID   string
	headers     http.Header
	clientOut   *LockedWriter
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

	metaMu   sync.RWMutex
	bodyMu   sync.Mutex
	sseBody  io.Closer
	closedMu sync.RWMutex
	closed   bool
	errMu    sync.Mutex
	fatalErr error

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	prodWG sync.WaitGroup
	teeWG  sync.WaitGroup
}

// NewSSETransport creates a new SSE / Streamable HTTP transport.
func NewSSETransport(serverURL string, headers http.Header, traceWriter io.Writer, opts ...Option) (*SSETransport, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &SSETransport{
		client: &http.Client{
			Timeout: 0,
			Transport: &http.Transport{
				ResponseHeaderTimeout: 30 * time.Second,
				DisableCompression:    true,
			},
		},
		url:         u,
		postURL:     u,
		headers:     cloneHeaders(headers),
		clientOut:   NewLockedWriter(cfg.clientOut),
		traceWriter: NewLockedWriter(traceWriter),
		gate:        cfg.gate,
		observers:   cfg.observers,
		redactor:    cfg.redactor,
		maxBytes:    cfg.maxFrameBytes,
		emitFrames:  cfg.emitFrames,
		frames:      make(chan Frame, 100),
		teeFrames:   make(chan Frame, 100),
		framesDone:  make(chan struct{}),
		done:        make(chan struct{}),
		ctx:         ctx,
		cancel:      cancel,
	}, nil
}

func cloneHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src)+2)
	for k, vals := range src {
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[k] = cp
	}
	return dst
}

func (t *SSETransport) setErr(err error) {
	if err == nil {
		return
	}
	t.errMu.Lock()
	if t.fatalErr == nil {
		t.fatalErr = err
	}
	t.errMu.Unlock()
}

// Err returns the first fatal transport or policy error.
func (t *SSETransport) Err() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.fatalErr
}

// Done closes when the SSE stream terminates.
func (t *SSETransport) Done() <-chan struct{} {
	return t.done
}

func (t *SSETransport) buildHeaders() http.Header {
	h := cloneHeaders(t.headers)
	t.metaMu.RLock()
	if t.sessionID != "" && h.Get("Mcp-Session-Id") == "" {
		h.Set("Mcp-Session-Id", t.sessionID)
	}
	t.metaMu.RUnlock()
	return h
}

func (t *SSETransport) getPostURL() string {
	t.metaMu.RLock()
	defer t.metaMu.RUnlock()
	return t.postURL.String()
}

func (t *SSETransport) setPostURL(raw string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return
	}
	resolved := t.url.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return
	}
	t.metaMu.Lock()
	t.postURL = resolved
	t.metaMu.Unlock()
}

func (t *SSETransport) sendTee(frame Frame) {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return
	}
	t.teeFrames <- frame
	t.closedMu.RUnlock()
}

// Start opens the SSE GET stream and starts tee processing.
func (t *SSETransport) Start(ctx context.Context) error {
	reqCtx, reqCancel := context.WithCancel(t.ctx)
	go func() {
		select {
		case <-ctx.Done():
			reqCancel()
		case <-t.ctx.Done():
			reqCancel()
		}
	}()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, t.url.String(), nil)
	if err != nil {
		reqCancel()
		return fmt.Errorf("create SSE GET request: %w", err)
	}
	req.Header = t.buildHeaders()
	req.Header.Set("Accept", "text/event-stream")

	resp, err := t.client.Do(req)
	if err != nil {
		reqCancel()
		return fmt.Errorf("connect to SSE endpoint: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		reqCancel()
		return fmt.Errorf("SSE connection failed: %s", resp.Status)
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.metaMu.Lock()
		t.sessionID = sid
		t.metaMu.Unlock()
	}

	t.bodyMu.Lock()
	t.sseBody = resp.Body
	t.bodyMu.Unlock()

	t.teeWG.Add(1)
	go t.teeLoop()

	t.prodWG.Add(1)
	go func() {
		defer t.prodWG.Done()
		defer close(t.done)
		defer resp.Body.Close()
		defer reqCancel()
		if err := t.readSSE(resp.Body); err != nil && t.ctx.Err() == nil && ctx.Err() == nil {
			t.setErr(err)
		}
	}()

	return nil
}

// Write gates and POSTs a JSON-RPC frame, streaming SSE responses or reading bounded JSON bodies.
func (t *SSETransport) Write(data []byte) (int, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return len(data), nil
	}
	cp := make([]byte, len(trimmed))
	copy(cp, trimmed)

	frame := Frame{Data: cp, IsClient: true, Timestamp: time.Now()}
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
		cp = forward
	}

	req, err := http.NewRequestWithContext(t.ctx, http.MethodPost, t.getPostURL(), bytes.NewReader(cp))
	if err != nil {
		return 0, fmt.Errorf("create POST request: %w", err)
	}
	req.Header = t.buildHeaders()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := t.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("POST request: %w", err)
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.metaMu.Lock()
		t.sessionID = sid
		t.metaMu.Unlock()
	}

	if resp.StatusCode >= 400 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("POST failed: %s: %s", resp.Status, t.redactor.Redact(snippet))
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return len(data), nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		if err := t.readSSE(resp.Body); err != nil {
			t.setErr(err)
			return 0, err
		}
		return len(data), nil
	}

	body, err := ReadBoundedBody(resp.Body, t.maxBytes)
	if err != nil {
		t.setErr(err)
		return 0, err
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := t.handleServerMessage(body); err != nil {
			t.setErr(err)
			return 0, err
		}
	}
	return len(data), nil
}

// ReadBoundedBody reads at most maxBytes from r, failing closed if more bytes exist.
func ReadBoundedBody(r io.Reader, maxBytes int) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBytes {
		return nil, ErrFrameTooLarge
	}
	return body, nil
}

func (t *SSETransport) handleServerMessage(payload []byte) error {
	cp := make([]byte, len(payload))
	copy(cp, payload)
	frame := Frame{Data: cp, IsClient: false, Timestamp: time.Now()}
	t.sendTee(frame)

	out := cp
	if t.gate != nil {
		fwd, _, err := t.gate.GateFrame(frame)
		if err != nil {
			return err
		}
		out = fwd
	}
	if len(out) > 0 {
		if err := writeFrameLine(t.clientOut, out); err != nil {
			return err
		}
	}
	return nil
}

// ReadSSEStream parses SSE events (supporting event: types, data: with/without space, and multi-line data:).
func ReadSSEStream(body io.Reader, maxBytes int, onEvent func(event, data string) error) error {
	reader := bufio.NewReaderSize(body, 64*1024)
	var eventName string
	var dataLines []string
	dataSize := 0

	dispatch := func() error {
		if len(dataLines) == 0 {
			eventName = ""
			return nil
		}
		joined := strings.Join(dataLines, "\n")
		ev := eventName
		eventName = ""
		dataLines = dataLines[:0]
		dataSize = 0
		return onEvent(ev, joined)
	}

	for {
		lineBytes, err := ReadLineBounded(reader, maxBytes)
		if len(lineBytes) == 0 && err == nil {
			if cbErr := dispatch(); cbErr != nil {
				return cbErr
			}
			continue
		}
		if len(lineBytes) > 0 {
			line := string(lineBytes)
			switch {
			case strings.HasPrefix(line, ":"):
				// SSE keepalive comment.
			case strings.HasPrefix(line, "event:"):
				eventName = strings.TrimPrefix(strings.TrimPrefix(line, "event:"), " ")
			case strings.HasPrefix(line, "data:"):
				d := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
				dataSize += len(d) + 1
				if dataSize > maxBytes {
					return ErrFrameTooLarge
				}
				dataLines = append(dataLines, d)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return dispatch()
			}
			return err
		}
	}
}

func (t *SSETransport) readSSE(body io.Reader) error {
	return ReadSSEStream(body, t.maxBytes, func(event, data string) error {
		if event == "endpoint" {
			t.setPostURL(data)
			return nil
		}
		return t.handleServerMessage([]byte(data))
	})
}

func (t *SSETransport) teeLoop() {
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

// Frames returns the read-only frame channel.
func (t *SSETransport) Frames() <-chan Frame {
	return t.frames
}

// Close shuts down the SSE transport cleanly without send-on-closed-channel panics.
func (t *SSETransport) Close() error {
	t.once.Do(func() {
		t.closedMu.Lock()
		t.closed = true
		t.closedMu.Unlock()

		close(t.framesDone)
		t.cancel()

		t.bodyMu.Lock()
		if t.sseBody != nil {
			_ = t.sseBody.Close()
		}
		t.bodyMu.Unlock()

		t.prodWG.Wait()
		close(t.teeFrames)
		t.teeWG.Wait()
		close(t.frames)
	})
	return t.Err()
}
