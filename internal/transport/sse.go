package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sshloktiwarii/mcpguard/internal/redact"
)

// SSETransport handles legacy SSE and Streamable HTTP MCP servers with inline policy gating.
type SSETransport struct {
	client      *http.Client
	url         *url.URL
	postURL     *url.URL
	sessionID   string
	headers     http.Header
	breaker     *CircuitBreaker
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

	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
	prodWG  sync.WaitGroup
	teeWG   sync.WaitGroup
	dropped atomic.Uint64
}

// SameOriginCheckRedirect rejects cross-origin HTTP redirects so custom auth/session headers never leak.
func SameOriginCheckRedirect(origin *url.URL) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if !sameOrigin(origin, req.URL) {
			return fmt.Errorf("blocked cross-origin redirect to %s://%s", req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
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
			Timeout:       0,
			CheckRedirect: SameOriginCheckRedirect(u),
			Transport: &http.Transport{
				ResponseHeaderTimeout: 30 * time.Second,
				DisableCompression:    true,
			},
		},
		url:         u,
		postURL:     u,
		headers:     cloneHeaders(headers),
		breaker:     NewCircuitBreaker(5, 15*time.Second),
		clientOut:   NewLockedWriter(cfg.clientOut),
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

func (t *SSETransport) setPostURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid SSE endpoint URL: %w", err)
	}
	resolved := t.url.ResolveReference(u)
	if !sameOrigin(t.url, resolved) {
		return fmt.Errorf("blocked cross-origin SSE endpoint %s://%s", resolved.Scheme, resolved.Host)
	}
	t.metaMu.Lock()
	t.postURL = resolved
	t.metaMu.Unlock()
	return nil
}

// DroppedFrames returns the number of tee frames dropped due to a slow observer or trace writer.
func (t *SSETransport) DroppedFrames() uint64 {
	return t.dropped.Load()
}

func (t *SSETransport) sendTee(frame Frame) {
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

	if !t.breaker.Allow() {
		return 0, ErrCircuitOpen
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
		t.breaker.RecordFailure()
		return 0, fmt.Errorf("POST request: %w", err)
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.metaMu.Lock()
		t.sessionID = sid
		t.metaMu.Unlock()
	}

	if resp.StatusCode >= 400 {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode >= 500 {
			t.breaker.RecordFailure()
		}
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("POST failed: %s: %s", resp.Status, t.redactor.Redact(snippet))
	}
	t.breaker.RecordSuccess()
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

	out := cp
	if t.gate != nil {
		fwd, _, err := t.gate.GateFrame(frame)
		if err != nil {
			t.sendTee(frame)
			return err
		}
		out = fwd
	}
	t.sendTee(Frame{Data: out, IsClient: false, Timestamp: frame.Timestamp})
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
			return t.setPostURL(data)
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
