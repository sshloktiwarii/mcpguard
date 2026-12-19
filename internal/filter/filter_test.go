package filter

import (
	"encoding/json"
	"testing"
)

func TestFilterTools_AllowlistAndZeroMatches(t *testing.T) {
	resp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file"},{"name":"write_file"},{"name":"delete_file"}]}}`)

	filtered, err := FilterTools(resp, []string{"read_file", " write_file "})
	if err != nil {
		t.Fatalf("FilterTools failed: %v", err)
	}
	var msg map[string]interface{}
	if err := json.Unmarshal(filtered, &msg); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	tools := msg["result"].(map[string]interface{})["tools"].([]interface{})
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}

	// Zero matches must marshal as "tools":[], never "tools":null.
	none, err := FilterTools(resp, []string{"nonexistent"})
	if err != nil {
		t.Fatalf("FilterTools zero-match failed: %v", err)
	}
	if string(none) == "" || !containsBytes(none, `"tools":[]`) {
		t.Fatalf("expected \"tools\":[] for zero matches, got %s", string(none))
	}
}

func TestFilterTools_EmptyAllowlistAndNonToolsFrame(t *testing.T) {
	resp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}]}}`)
	out, err := FilterTools(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != string(resp) {
		t.Fatalf("expected unchanged frame, got %s", string(out))
	}

	other := []byte(`{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`)
	out, err = FilterTools(other, []string{"a"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != string(other) {
		t.Fatalf("expected non-tools frame unchanged, got %s", string(out))
	}
}

func TestCheckDestructive(t *testing.T) {
	for _, bad := range []string{
		`{"cmd":"rm -rf /important"}`,
		`{"cmd":"mkfs.ext4 /dev/sda1"}`,
		`{"cmd":"dd if=/dev/zero of=/dev/sda"}`,
		`{"cmd":"chmod -R 777 /"}`,
		`{"cmd":":(){ :|:& };:"}`,
	} {
		if blocked, _ := CheckDestructive([]byte(bad)); !blocked {
			t.Errorf("expected destructive payload blocked: %s", bad)
		}
	}
	if blocked, _ := CheckDestructive([]byte(`{"cmd":"ls -la /tmp"}`)); blocked {
		t.Fatal("expected benign command allowed")
	}
}

func TestIsAllowed(t *testing.T) {
	if !IsAllowed("anything", nil) {
		t.Fatal("empty allowlist must allow everything")
	}
	if !IsAllowed("read_file", []string{"read_file", "list_dir"}) {
		t.Fatal("expected read_file to be allowed")
	}
	if IsAllowed("delete_file", []string{"read_file", "list_dir"}) {
		t.Fatal("expected delete_file to be denied")
	}
}

func containsBytes(b []byte, sub string) bool {
	return len(sub) <= len(b) && string(b) != "" && func() bool {
		s := string(b)
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}()
}
