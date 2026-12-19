package transport

import (
	"strings"
	"testing"
)

func TestPolicyGate_SlimMode(t *testing.T) {
	gate := NewPolicyGate(nil, false, []string{"read_file"})
	gate.SetSlim(true)

	// Record tools/list and verify response is slimmed to search_tools + call_tool.
	if _, _, err := gate.GateFrame(Frame{Data: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`), IsClient: true}); err != nil {
		t.Fatalf("client tools/list: %v", err)
	}
	fwd, _, err := gate.GateFrame(Frame{
		Data:     []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"Read a local file","inputSchema":{"type":"object"}},{"name":"delete_file","description":"Delete a file","inputSchema":{"type":"object"}}]}}`),
		IsClient: false,
	})
	if err != nil {
		t.Fatalf("server tools/list: %v", err)
	}
	if !strings.Contains(string(fwd), "search_tools") || !strings.Contains(string(fwd), "call_tool") || strings.Contains(string(fwd), "read_file") {
		t.Fatalf("expected slimmed catalog only, got %s", string(fwd))
	}

	// search_tools runs locally and returns only allowlisted read_file.
	fwd, rej, err := gate.GateFrame(Frame{
		Data:     []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"read"}}}`),
		IsClient: true,
	})
	if err != nil || fwd != nil || !strings.Contains(string(rej), "read_file") || strings.Contains(string(rej), "delete_file") {
		t.Fatalf("unexpected search_tools response: fwd=%s rej=%s err=%v", fwd, rej, err)
	}

	// call_tool for allowed tool rewrites to tools/call.
	fwd, rej, err = gate.GateFrame(Frame{
		Data:     []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"read_file","arguments":{"path":"/tmp/a"}}}}`),
		IsClient: true,
	})
	if err != nil || rej != nil || !strings.Contains(string(fwd), `"name":"read_file"`) {
		t.Fatalf("expected rewritten tools/call, got fwd=%s rej=%s err=%v", fwd, rej, err)
	}

	// call_tool for disallowed tool is still blocked by --allow.
	fwd, rej, err = gate.GateFrame(Frame{
		Data:     []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"delete_file","arguments":{}}}}`),
		IsClient: true,
	})
	if err != nil || fwd != nil || !strings.Contains(string(rej), "blocked by mcpguard --allow policy") {
		t.Fatalf("expected disallowed call_tool blocked, got fwd=%s rej=%s err=%v", fwd, rej, err)
	}
}
