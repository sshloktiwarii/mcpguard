package transport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/sshloktiwarii/mcpguard/internal/filter"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"github.com/sshloktiwarii/mcpguard/internal/redact"
)

type PolicyGate struct {
	tracker          *IDTracker
	lockMgr          *lock.LockManager
	explicitLock     bool
	allowlist        []string
	warnDestructive  bool
	blockDestructive bool
	slim             bool
	redactor         *redact.Redactor
	catalog          slimCatalog
	pageMu           sync.Mutex
	paginating       bool
	seenPageTools    map[string]struct{}
}

// SetWarnDestructive enables best-effort regex warnings on stderr for outbound tools/call frames.
func (g *PolicyGate) SetWarnDestructive(enabled bool) {
	g.warnDestructive = enabled
}

// SetBlockDestructive enables deprecated best-effort regex blocking on outbound tools/call frames.
func (g *PolicyGate) SetBlockDestructive(enabled bool) {
	g.blockDestructive = enabled
}

// SetSlim enables progressive-disclosure mode (exposes only search_tools and call_tool).
func (g *PolicyGate) SetSlim(enabled bool) {
	g.slim = enabled
}

// SetRedactIO enables live payload redaction on forwarded client and server frames.
func (g *PolicyGate) SetRedactIO(r *redact.Redactor) {
	g.redactor = r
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
		fwd, rej, err := g.gateClient(frame.Data)
		if err == nil && g.redactor != nil && len(fwd) > 0 {
			fwd = g.redactor.Redact(fwd)
		}
		return fwd, rej, err
	}
	fwd, rej, err := g.gateServer(frame.Data)
	if err == nil && g.redactor != nil && len(fwd) > 0 {
		fwd = g.redactor.Redact(fwd)
	}
	return fwd, rej, err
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
	if g.warnDestructive || g.blockDestructive {
		if rawArgs, err := json.Marshal(params["arguments"]); err == nil {
			if matched, reason := filter.CheckDestructive(rawArgs); matched {
				if g.blockDestructive {
					if id == nil {
						return nil
					}
					return jsonRPCError(id, -32602, fmt.Sprintf("tool %q blocked by mcpguard --block-destructive: %s", name, reason))
				}
				fmt.Fprintf(os.Stderr, "mcpguard: warning: tool %q matched best-effort destructive regex: %s\n", name, reason)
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
