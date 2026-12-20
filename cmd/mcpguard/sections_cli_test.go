package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sshloktiwarii/mcpguard/internal/lock"
)

func writeFakeMCPServer(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0755); err != nil {
		t.Fatalf("write fake server %s: %v", name, err)
	}
	return p
}

func TestCLI_LockVerifyAuditWithPromptsAndResources(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	script := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{},"prompts":{},"resources":{}}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"read_file","description":"Read a file","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"method":"prompts/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"prompts":[{"name":"summarize","description":"Summarize text"}]}}\n' "$id" ;;
    *'"method":"resources/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"file:///a.txt","name":"a"}]}}\n' "$id" ;;
    *'"method":"resources/templates/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"resourceTemplates":[{"uriTemplate":"file:///{path}","name":"files"}]}}\n' "$id" ;;
  esac
done
`
	srv := writeFakeMCPServer(t, dir, "full.sh", script)

	if code := runLock([]string{"--lock-file", lockPath, "--", "sh", srv}); code != ExitOK {
		t.Fatalf("runLock exited %d", code)
	}
	mgr := lock.NewLockManager(lockPath)
	lf, err := mgr.LoadLockFile()
	if err != nil {
		t.Fatalf("LoadLockFile: %v", err)
	}
	if len(lf.Tools) != 1 || len(lf.Prompts) != 1 || len(lf.Resources) != 2 {
		t.Fatalf("expected 1 tool, 1 prompt, 2 resources; got %d/%d/%d", len(lf.Tools), len(lf.Prompts), len(lf.Resources))
	}

	if code := runVerify([]string{"--lock-file", lockPath, "--", "sh", srv}); code != ExitOK {
		t.Fatalf("runVerify exited %d", code)
	}

	// Capture audit stdout
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	code := runAudit([]string{"--lock-file", lockPath, "--", "sh", srv})
	_ = w.Close()
	os.Stdout = old
	if code != ExitOK {
		t.Fatalf("runAudit exited %d", code)
	}
	buf := make([]byte, 8192)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	if !strings.Contains(out, "Prompts: ~") || !strings.Contains(out, "Resources: ~") {
		t.Fatalf("expected Prompts and Resources token estimates in audit output, got:\n%s", out)
	}
}

func TestCLI_ToolsOnlyServerMethodNotFoundFallback(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	script := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"ping","description":"pong","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"method":"prompts/list"'*|*'"method":"resources/list"'*|*'"method":"resources/templates/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id" ;;
  esac
done
`
	srv := writeFakeMCPServer(t, dir, "tools_only.sh", script)

	if code := runLock([]string{"--lock-file", lockPath, "--", "sh", srv}); code != ExitOK {
		t.Fatalf("runLock exited %d", code)
	}
	if code := runVerify([]string{"--lock-file", lockPath, "--", "sh", srv}); code != ExitOK {
		t.Fatalf("runVerify exited %d", code)
	}
}
