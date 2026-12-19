package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"sync"
	"sync/atomic"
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

// TrackedCall stores the outbound request metadata needed for gating and latency telemetry.
type TrackedCall struct {
	Method    string
	Tool      string
	StartTime time.Time
}

// ToolStats holds per-tool call count, error count, and latency percentiles (ms).
type ToolStats struct {
	Tool   string  `json:"tool"`
	Calls  int     `json:"calls"`
	Errors int     `json:"errors"`
	P50Ms  float64 `json:"p50Ms"`
	P95Ms  float64 `json:"p95Ms"`
	P99Ms  float64 `json:"p99Ms"`
}

type rawToolStats struct {
	calls     int
	errors    int
	latencies []time.Duration
}

// IDTracker correlates JSON-RPC request IDs to method/tool metadata and tracks per-tool latency.
type IDTracker struct {
	mu    sync.Mutex
	max   int
	order []string
	m     map[string]TrackedCall
	stats map[string]*rawToolStats
}

// NewIDTracker creates a bounded IDTracker.
func NewIDTracker(maxEntries int) *IDTracker {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTrackedIDs
	}
	return &IDTracker{
		max:   maxEntries,
		m:     make(map[string]TrackedCall),
		stats: make(map[string]*rawToolStats),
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

	tool := ""
	if method == "tools/call" {
		if params, ok := obj["params"].(map[string]interface{}); ok {
			tool, _ = params["name"].(string)
		}
	}

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if _, exists := tr.m[idKey]; !exists {
		if len(tr.order) >= tr.max {
			// Prefer evicting non-tools/list entries so pending schema checks cannot be dropped under burst.
			evictIdx := -1
			for i, k := range tr.order {
				if tr.m[k].Method != "tools/list" {
					evictIdx = i
					break
				}
			}
			if evictIdx >= 0 {
				oldest := tr.order[evictIdx]
				tr.order = append(tr.order[:evictIdx], tr.order[evictIdx+1:]...)
				delete(tr.m, oldest)
			}
		}
		tr.order = append(tr.order, idKey)
	}
	tr.m[idKey] = TrackedCall{Method: method, Tool: tool, StartTime: time.Now()}
}

// Pop returns and removes the correlated method for a JSON-RPC response id.
func (tr *IDTracker) Pop(rawID interface{}) (string, bool) {
	call, ok := tr.PopEntry(rawID, false)
	return call.Method, ok
}

// PopEntry removes the correlated TrackedCall and records per-tool latency/error telemetry.
func (tr *IDTracker) PopEntry(rawID interface{}, isErr bool) (TrackedCall, bool) {
	idKey, ok := canonicalID(rawID)
	if !ok {
		return TrackedCall{}, false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	call, exists := tr.m[idKey]
	if !exists {
		return TrackedCall{}, false
	}
	delete(tr.m, idKey)

	statKey := call.Method
	if call.Tool != "" {
		statKey = call.Tool
	}
	st, ok := tr.stats[statKey]
	if !ok {
		st = &rawToolStats{}
		tr.stats[statKey] = st
	}
	st.calls++
	if isErr {
		st.errors++
	}
	const maxSamples = 1024
	sample := time.Since(call.StartTime)
	if len(st.latencies) < maxSamples {
		st.latencies = append(st.latencies, sample)
	} else {
		// Ring overwrite keeps percentiles reflecting recent calls.
		st.latencies[(st.calls-1)%maxSamples] = sample
	}
	return call, true
}

// TelemetrySnapshot returns sorted per-tool call counts, error counts, and p50/p95/p99 latencies in ms.
func (tr *IDTracker) TelemetrySnapshot() []ToolStats {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	keys := make([]string, 0, len(tr.stats))
	for k := range tr.stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]ToolStats, 0, len(keys))
	for _, k := range keys {
		st := tr.stats[k]
		var p50, p95, p99 float64
		if len(st.latencies) > 0 {
			cp := make([]time.Duration, len(st.latencies))
			copy(cp, st.latencies)
			sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
			p50 = percentileMs(cp, 0.50)
			p95 = percentileMs(cp, 0.95)
			p99 = percentileMs(cp, 0.99)
		}
		out = append(out, ToolStats{
			Tool:   k,
			Calls:  st.calls,
			Errors: st.errors,
			P50Ms:  p50,
			P95Ms:  p95,
			P99Ms:  p99,
		})
	}
	return out
}

func percentileMs(sorted []time.Duration, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return float64(sorted[idx]) / float64(time.Millisecond)
}

// Telemetry returns the policy gate's per-tool latency and error snapshot.
func (g *PolicyGate) Telemetry() []ToolStats {
	return g.tracker.TelemetrySnapshot()
}

// PolicyGate correlates id->method, verifies mcp.lock on tools/list (including paginated responses),
// and enforces --allow on both tools/list and tools/call.
type PolicyGate struct {
	tracker          *IDTracker
	lockMgr          *lock.LockManager
	explicitLock     bool
	allowlist        []string
	blockDestructive bool
	slim             bool
	catalog          slimCatalog
	pageMu           sync.Mutex
	paginating       bool
	seenPageTools    map[string]struct{}
}

// SetBlockDestructive enables cipher-sec destructive command filtering on outbound tools/call frames.
func (g *PolicyGate) SetBlockDestructive(enabled bool) {
	g.blockDestructive = enabled
}

// SetSlim enables progressive-disclosure mode (exposes only search_tools and call_tool).
func (g *PolicyGate) SetSlim(enabled bool) {
	g.slim = enabled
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
		if g.slim {
			if method, _ := msg["method"].(string); method == "tools/call" {
				params, _ := msg["params"].(map[string]interface{})
				name, _ := params["name"].(string)
				if name == "search_tools" {
					args, _ := params["arguments"].(map[string]interface{})
					q, _ := args["query"].(string)
					return nil, g.catalog.searchResponse(msg["id"], q), nil
				}
				if rewritten, ok := unwrapCallTool(msg); ok {
					var rwObj map[string]interface{}
					if json.Unmarshal(rewritten, &rwObj) == nil {
						if resp := g.checkToolCall(rwObj); resp != nil {
							return nil, resp, nil
						}
						g.tracker.recordOne(rwObj)
						return rewritten, nil, nil
					}
					return nil, rewritten, nil
				}
			}
		}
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
	method, _ := obj["method"].(string)
	if method != "tools/call" {
		return nil
	}
	id := obj["id"]
	params, _ := obj["params"].(map[string]interface{})
	name, _ := params["name"].(string)

	if len(g.allowlist) > 0 && !filter.IsAllowed(name, g.allowlist) {
		if id == nil {
			return nil
		}
		return jsonRPCError(id, -32602, fmt.Sprintf("tool %q blocked by mcpguard --allow policy", name))
	}
	if g.blockDestructive {
		if rawArgs, err := json.Marshal(params["arguments"]); err == nil {
			if blocked, reason := filter.CheckDestructive(rawArgs); blocked {
				if id == nil {
					return nil
				}
				return jsonRPCError(id, -32602, fmt.Sprintf("tool %q blocked by mcpguard --block-destructive: %s", name, reason))
			}
		}
	}
	return nil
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
	_, isErr := obj["error"]
	call, tracked := g.tracker.PopEntry(id, isErr && obj["error"] != nil)
	if !tracked || call.Method != "tools/list" {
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
			if err := g.verifyToolsPage(raw); err != nil {
				return nil, &DriftError{Message: err.Error()}
			}
		}
	}

	if len(g.allowlist) > 0 {
		filtered, err := filter.FilterTools(raw, g.allowlist)
		if err != nil {
			return nil, fmt.Errorf("filter tools/list: %w", err)
		}
		raw = filtered
	}
	if g.slim {
		g.catalog.updateFromResponse(raw)
		return SlimToolsListResponse(id), nil
	}
	return raw, nil
}

func (g *PolicyGate) verifyToolsPage(raw []byte) error {
	nextCursor := lock.ExtractNextCursor(raw)

	g.pageMu.Lock()
	defer g.pageMu.Unlock()

	if nextCursor == "" && !g.paginating {
		res, err := g.lockMgr.VerifyDetailed(raw)
		if err != nil {
			return err
		}
		if !res.Passed {
			return fmt.Errorf("%s", res.Message)
		}
		return nil
	}

	// Paginated tools/list: verify every tool on each page against mcp.lock, then confirm no pinned tool is missing on the final page.
	schemas, err := lock.ExtractToolsFromResponse(raw)
	if err != nil {
		return err
	}
	lf, err := g.lockMgr.LoadLockFile()
	if err != nil {
		return err
	}
	if len(lf.Tools) == 0 {
		return fmt.Errorf("lock file %q has no tool entries; refusing to fail open", g.lockMgr.Path())
	}
	pinned := make(map[string]string, len(lf.Tools))
	for _, e := range lf.Tools {
		pinned[e.Name] = e.Hash
	}

	if !g.paginating {
		g.seenPageTools = make(map[string]struct{}, len(lf.Tools))
		g.paginating = true
	}

	for _, s := range schemas {
		if _, dup := g.seenPageTools[s.Name]; dup {
			g.paginating = false
			g.seenPageTools = nil
			return fmt.Errorf("duplicate tool name %q across paginated tools/list", s.Name)
		}
		wantHash, exists := pinned[s.Name]
		if !exists {
			g.paginating = false
			g.seenPageTools = nil
			return fmt.Errorf("tool %q added (not in lock file)", s.Name)
		}
		gotHash, err := lock.HashToolSchema(s)
		if err != nil {
			g.paginating = false
			g.seenPageTools = nil
			return err
		}
		if gotHash != wantHash {
			g.paginating = false
			g.seenPageTools = nil
			return fmt.Errorf("tool %q modified (hash mismatch)", s.Name)
		}
		g.seenPageTools[s.Name] = struct{}{}
	}

	if nextCursor == "" {
		seen := g.seenPageTools
		g.paginating = false
		g.seenPageTools = nil
		for name := range pinned {
			if _, ok := seen[name]; !ok {
				return fmt.Errorf("tool %q removed (missing across paginated tools/list)", name)
			}
		}
	}
	return nil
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

