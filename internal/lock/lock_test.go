package lock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "schemas", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestCanonicalizeJSON_RFC8785(t *testing.T) {
	// RFC 8785 §3.2.2.2 (no HTML escaping, \b/\f), §3.2.2.3 (ECMAScript numbers), §3.2.3 (UTF-16 key order).
	negZero := -0.0
	input := map[string]interface{}{
		"\uE000": "pua",
		"😀":      "emoji-surrogate-first",
		"html":   "<tag>&\"x\"\b\f",
		"nums":   []interface{}{negZero, float64(1e21), float64(1e-7), float64(0.000001)},
	}
	got, err := CanonicalizeJSON(input)
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	want := `{"html":"<tag>&\"x\"\b\f","nums":[0,1e+21,1e-7,0.000001],"😀":"emoji-surrogate-first","` + "\uE000" + `":"pua"}`
	if string(got) != want {
		t.Fatalf("JCS mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestLockVerify_Fixtures(t *testing.T) {
	baseline := readFixture(t, "baseline.json")
	reordered := readFixture(t, "reordered.json")
	oneWord := readFixture(t, "one_word_edit.json")
	annotMut := readFixture(t, "annotations_mutation.json")
	dupName := readFixture(t, "duplicate_name.json")
	dupKey := readFixture(t, "duplicate_json_key.json")

	mgr := NewLockManager(filepath.Join(t.TempDir(), "mcp.lock"))
	added, mod, rem, err := mgr.Lock(baseline)
	if err != nil || added != 1 || mod != 0 || rem != 0 {
		t.Fatalf("Lock baseline: added=%d mod=%d rem=%d err=%v", added, mod, rem, err)
	}

	ok, msg, err := mgr.Verify(reordered)
	if err != nil || !ok {
		t.Fatalf("reordered keys must pass: ok=%v err=%v msg=%s", ok, err, msg)
	}

	for name, data := range map[string][]byte{
		"one_word_edit":        oneWord,
		"annotations_mutation": annotMut,
	} {
		t.Run(name, func(t *testing.T) {
			ok, diff, err := mgr.Verify(data)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ok {
				t.Fatalf("%s must fail closed", name)
			}
			if !strings.Contains(diff, "--- a/read_file") || !strings.Contains(diff, "+++ b/read_file") || !strings.Contains(diff, "@@ ") {
				t.Fatalf("expected unified diff headers, got:\n%s", diff)
			}
		})
	}

	if _, _, err := mgr.Verify(dupName); err == nil || !strings.Contains(err.Error(), "duplicate tool name") {
		t.Fatalf("expected duplicate tool name rejection, got %v", err)
	}
	if _, _, err := mgr.Verify(dupKey); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
		t.Fatalf("expected duplicate JSON key rejection, got %v", err)
	}
}

func TestLockVerify_FailsClosedWhenMissingOrEmpty(t *testing.T) {
	baseline := readFixture(t, "baseline.json")

	missingMgr := NewLockManager(filepath.Join(t.TempDir(), "missing.lock"))
	ok, msg, err := missingMgr.Verify(baseline)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok || !strings.Contains(msg, "not found") {
		t.Fatalf("missing lockfile must fail closed: ok=%v msg=%s", ok, msg)
	}

	emptyPath := filepath.Join(t.TempDir(), "empty.lock")
	if err := os.WriteFile(emptyPath, []byte(`{"version":"1","tools":[]}`), 0644); err != nil {
		t.Fatalf("write empty lockfile: %v", err)
	}
	emptyMgr := NewLockManager(emptyPath)
	ok, msg, err = emptyMgr.Verify(baseline)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok || !strings.Contains(msg, "no tool entries") {
		t.Fatalf("empty lockfile must fail closed: ok=%v msg=%s", ok, msg)
	}
}

func TestLockVerify_PinsTitleOutputSchemaAndMeta(t *testing.T) {
	cases := []struct {
		name string
		resp string
	}{
		{"title", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","title":"B","description":"d","inputSchema":{"type":"object"}}]}}`},
		{"outputSchema", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","title":"A","description":"d","inputSchema":{"type":"object"},"outputSchema":{"type":"string"}}]}}`},
		{"_meta", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","title":"A","description":"d","inputSchema":{"type":"object"},"_meta":{"x":"y"}}]}}`},
	}
	base := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","title":"A","description":"d","inputSchema":{"type":"object"}}]}}`)

	mgr := NewLockManager(filepath.Join(t.TempDir(), "mcp.lock"))
	if _, _, _, err := mgr.Lock(base); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	for _, tc := range cases {
		ok, _, err := mgr.Verify([]byte(tc.resp))
		if err != nil || ok {
			t.Fatalf("%s mutation must fail: ok=%v err=%v", tc.name, ok, err)
		}
	}
}

func TestLockUpdate_SingleToolOnly(t *testing.T) {
	mgr := NewLockManager(filepath.Join(t.TempDir(), "mcp.lock"))
	v1 := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","description":"v1","inputSchema":{"type":"object"}},{"name":"b","description":"v1","inputSchema":{"type":"object"}}]}}`)
	v2 := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","description":"v2","inputSchema":{"type":"object"}},{"name":"b","description":"v2","inputSchema":{"type":"object"}}]}}`)

	if _, _, _, err := mgr.Lock(v1); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	mod, err := mgr.LockUpdate(v2, "a")
	if err != nil || !mod {
		t.Fatalf("LockUpdate failed: mod=%v err=%v", mod, err)
	}
	res, err := mgr.VerifyDetailed(v2)
	if err != nil || res.Passed {
		t.Fatalf("expected tool b to remain drifted: res=%+v err=%v", res, err)
	}
	if len(res.Diffs) != 1 || res.Diffs[0].Name != "b" {
		t.Fatalf("expected only tool b to drift, got %+v", res.Diffs)
	}
}

func TestLockServerBindingAndSecretRedaction(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "mcp.lock")
	mgr := NewLockManager(lockPath)
	mgr.SetServer("https://api.example.com/mcp")

	raw := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","description":"uses sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789","inputSchema":{"type":"object"}}]}}`)
	if _, _, _, err := mgr.Lock(raw); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}

	// Stored mcp.lock must not persist the raw secret description.
	saved, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if strings.Contains(string(saved), "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789") {
		t.Fatalf("mcp.lock leaked secret from tool description: %s", saved)
	}

	// Verifying with matching server passes (raw schema hash still matches).
	if ok, msg, err := mgr.Verify(raw); err != nil || !ok {
		t.Fatalf("same server verify failed: ok=%v err=%v msg=%s", ok, err, msg)
	}

	// Verifying with different server fails closed.
	other := NewLockManager(lockPath)
	other.SetServer("https://other.example.com/mcp")
	if ok, msg, err := other.Verify(raw); err != nil || ok || !strings.Contains(msg, "server mismatch") {
		t.Fatalf("expected server mismatch failure, got ok=%v err=%v msg=%s", ok, err, msg)
	}
}

func TestExtractNextCursor(t *testing.T) {
	p1 := readFixture(t, "pagination_page1.json")
	p2 := readFixture(t, "pagination_page2.json")
	if got := ExtractNextCursor(p1); got != "page2" {
		t.Fatalf("expected page2, got %q", got)
	}
	if got := ExtractNextCursor(p2); got != "" {
		t.Fatalf("expected empty cursor, got %q", got)
	}
}
