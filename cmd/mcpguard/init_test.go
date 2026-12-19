package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPatchAndUndoMCPConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	orig := `{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {"FOO": "bar"}
    },
    "already": {
      "command": "mcpguard",
      "args": ["wrap", "--", "python", "-m", "srv"]
    },
    "remote": {
      "url": "https://example.com/mcp"
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Dry-run does not touch disk.
	n, err := patchMCPConfig(cfgPath, "/usr/local/bin/mcpguard", false, true)
	if err != nil || n != 1 {
		t.Fatalf("dry-run expected 1 wrapped, got n=%d err=%v", n, err)
	}
	if _, err := os.Stat(cfgPath + backupSuffix); err == nil {
		t.Fatal("dry-run must not create backup")
	}

	// Real patch wraps only "fs" with explicit absolute path, creates backup, preserves env and remote.
	n, err = patchMCPConfig(cfgPath, "/usr/local/bin/mcpguard", false, false)
	if err != nil || n != 1 {
		t.Fatalf("patch expected 1 wrapped, got n=%d err=%v", n, err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read patched: %v", err)
	}
	var parsed map[string]map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse patched: %v", err)
	}
	fsEntry := parsed["mcpServers"]["fs"]
	if fsEntry["command"] != "/usr/local/bin/mcpguard" {
		t.Fatalf("expected /usr/local/bin/mcpguard command, got %v", fsEntry["command"])
	}
	if envMap, _ := fsEntry["env"].(map[string]interface{}); envMap["FOO"] != "bar" {
		t.Fatalf("env not preserved: %v", fsEntry["env"])
	}

	// Idempotent re-run wraps 0 servers.
	n, err = patchMCPConfig(cfgPath, "/usr/local/bin/mcpguard", false, false)
	if err != nil || n != 0 {
		t.Fatalf("second run expected 0 wrapped, got n=%d err=%v", n, err)
	}

	// Undo restores exact original bytes.
	if err := restoreMCPConfig(cfgPath, false); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("restored mismatch:\ngot:\n%s\nwant:\n%s", restored, orig)
	}
}
