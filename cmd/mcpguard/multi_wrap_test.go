package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/sshloktiwarii/mcpguard/internal/transport"
)

func TestMultiWrap_CollisionResolutionAndSlim(t *testing.T) {
	dir := t.TempDir()
	mkBackend := func(file, tag string) string {
		script := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"ping","description":"Ping ` + tag + `","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"pong-` + tag + `"}]}}\n' "$id" ;;
  esac
done
`
		return writeFakeMCPServer(t, dir, file, script)
	}

	srvA := mkBackend("a.sh", "alpha")
	srvB := mkBackend("b.sh", "beta")

	cfg := &transport.MultiServerConfig{
		Servers: map[string]transport.ServerConfig{
			"alpha": {Command: "sh", Args: []string{srvA}},
			"beta":  {Command: "sh", Args: []string{srvB}},
		},
	}

	gate := transport.NewPolicyGate(nil, false, nil)
	gate.SetSlim(true)

	in := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"beta"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"beta__ping","arguments":{}}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"alpha__ping","arguments":{}}}}`,
	}, "\n") + "\n")

	var out bytes.Buffer
	code := runMultiWrap(context.Background(), cfg, gate, nil, false, in, &out)
	if code != ExitOK {
		t.Fatalf("runMultiWrap exited %d", code)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], "search_tools") || !strings.Contains(lines[1], "call_tool") {
		t.Fatalf("expected slimmed tools/list, got %s", lines[1])
	}
	if !strings.Contains(lines[2], "beta__ping") || strings.Contains(lines[2], "alpha__ping") {
		t.Fatalf("expected search_tools to find beta__ping only, got %s", lines[2])
	}
	if !strings.Contains(lines[3], "pong-beta") {
		t.Fatalf("expected call_tool beta__ping -> pong-beta, got %s", lines[3])
	}
	if !strings.Contains(lines[4], "pong-alpha") {
		t.Fatalf("expected call_tool alpha__ping -> pong-alpha, got %s", lines[4])
	}
}
