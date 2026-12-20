package transport

import (
	"bytes"
	"encoding/json"
	"sort"
	"sync"
	"time"
)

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
