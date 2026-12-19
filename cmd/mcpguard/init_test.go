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

	// Backup preservation across adding a second server, plus per-server --lock files.
	twoCfg := filepath.Join(t.TempDir(), "two.json")
	twoOrig := `{
  "mcpServers": {
    "alpha": {
      "command": "` + os.Args[0] + `",
      "args": ["-test.run=TestHelperMCPServer"],
      "env": {"MCPGUARD_TEST_HELPER": "1"}
    }
  }
}`
	if err := os.WriteFile(twoCfg, []byte(twoOrig), 0600); err != nil {
		t.Fatalf("write twoCfg: %v", err)
	}
	t.Setenv("MCPGUARD_TEST_HELPER", "1")
	if n, err := patchMCPConfig(twoCfg, "/usr/local/bin/mcpguard", true, false); err != nil || n != 1 {
		t.Fatalf("first patch --lock failed: n=%d err=%v", n, err)
	}
	// Add a second server after initial patch and re-run; original backup must remain unchanged.
	rawTwo, _ := os.ReadFile(twoCfg)
	var obj map[string]map[string]map[string]interface{}
	_ = json.Unmarshal(rawTwo, &obj)
	obj["mcpServers"]["beta"] = map[string]interface{}{
		"command": os.Args[0],
		"args":    []string{"-test.run=TestHelperMCPServer"},
	}
	updated, _ := json.MarshalIndent(obj, "", "  ")
	_ = os.WriteFile(twoCfg, updated, 0600)
	if n, err := patchMCPConfig(twoCfg, "/usr/local/bin/mcpguard", true, false); err != nil || n != 1 {
		t.Fatalf("second patch --lock failed: n=%d err=%v", n, err)
	}
	bakBytes, _ := os.ReadFile(twoCfg + backupSuffix)
	if string(bakBytes) != twoOrig {
		t.Fatalf("original backup was overwritten:\ngot:\n%s\nwant:\n%s", bakBytes, twoOrig)
	}
	lockDir := filepath.Join(filepath.Dir(twoCfg), "mcpguard-locks")
	for _, name := range []string{"alpha.lock", "beta.lock"} {
		if _, err := os.Stat(filepath.Join(lockDir, name)); err != nil {
			t.Fatalf("expected per-server lockfile %s: %v", name, err)
		}
	}
	rawFinal, _ := os.ReadFile(twoCfg)
	var finalObj map[string]map[string]map[string]interface{}
	_ = json.Unmarshal(rawFinal, &finalObj)
	alphaArgs := toStringSlice(finalObj["mcpServers"]["alpha"]["args"])
	if len(alphaArgs) < 4 || alphaArgs[1] != "--lock-file" || filepath.Base(alphaArgs[2]) != "alpha.lock" {
		t.Fatalf("expected --lock-file alpha.lock in patched args, got %v", alphaArgs)
	}
}
