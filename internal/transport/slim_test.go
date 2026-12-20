package transport

import (
	"encoding/json"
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

func TestSlimCatalog_BM25Ranking(t *testing.T) {
	cat := &slimCatalog{}
	cat.updateFromResponse([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[
		{"name":"list_directory","description":"List files in a directory","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}},
		{"name":"search_issues","description":"Search GitHub repository issues by label and author","inputSchema":{"type":"object","properties":{"repo":{"type":"string"},"author":{"type":"string"}}}},
		{"name":"read_file","description":"Read contents of a local file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}}
	]}}`))

	parseNames := func(raw []byte) []string {
		var resp struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("unmarshal resp: %v", err)
		}
		var tools []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &tools); err != nil {
			t.Fatalf("unmarshal tools: %v", err)
		}
		names := make([]string, len(tools))
		for i, tl := range tools {
			names[i] = tl.Name
		}
		return names
	}

	// Multi-word task query ranks search_issues first.
	got := parseNames(cat.searchResponse(1, "github author issues"))
	if len(got) == 0 || got[0] != "search_issues" {
		t.Fatalf("expected search_issues first for multi-word query, got %v", got)
	}

	// Empty query returns all tools.
	if all := parseNames(cat.searchResponse(2, "   ")); len(all) != 3 {
		t.Fatalf("expected 3 tools for empty query, got %v", all)
	}

	// No-match query degrades gracefully to empty slice.
	if none := parseNames(cat.searchResponse(3, "nonexistent_xyz_token")); len(none) != 0 {
		t.Fatalf("expected 0 tools for no-match query, got %v", none)
	}
}
