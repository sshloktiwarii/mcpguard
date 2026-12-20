package transport

import (
	"strings"
	"testing"
)

func TestParseMultiServerConfig(t *testing.T) {
	raw := []byte(`{
		"mcpServers": {
			"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]},
			"git": {"command": "uvx", "args": ["mcp-server-git"]}
		}
	}`)
	cfg, err := ParseMultiServerConfig(raw)
	if err != nil {
		t.Fatalf("ParseMultiServerConfig: %v", err)
	}
	names := cfg.SortedNames()
	if len(names) != 2 || names[0] != "fs" || names[1] != "git" {
		t.Fatalf("unexpected server names: %v", names)
	}

	ns := NamespaceTool("fs", "read_file")
	srv, tool, ok := SplitNamespacedTool(ns)
	if !ok || srv != "fs" || tool != "read_file" {
		t.Fatalf("unexpected split for %q: (%q, %q, %v)", ns, srv, tool, ok)
	}
}

func TestParseMultiServerConfig_RejectsDuplicateKeys(t *testing.T) {
	dup := []byte(`{
		"mcpServers": {
			"fs": {"command": "echo", "args": ["a"]},
			"fs": {"command": "echo", "args": ["b"]}
		}
	}`)
	_, err := ParseMultiServerConfig(dup)
	if err == nil || !strings.Contains(err.Error(), "duplicate server key") {
		t.Fatalf("expected duplicate server key error, got %v", err)
	}
}

func TestParseMultiServerConfig_RejectsEmptyCommand(t *testing.T) {
	bad := []byte(`{"mcpServers":{"fs":{"args":["/tmp"]}}}`)
	if _, err := ParseMultiServerConfig(bad); err == nil {
		t.Fatal("expected error for missing command")
	}
}
