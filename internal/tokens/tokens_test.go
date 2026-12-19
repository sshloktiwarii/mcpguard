package tokens

import (
	"strings"
	"testing"
)

func TestEstimator_DedupAndSortedTableWithLock(t *testing.T) {
	e, err := NewEstimator()
	if err != nil {
		t.Fatalf("NewEstimator failed: %v", err)
	}

	frame := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"zeta","description":"Zeta tool","inputSchema":{"type":"object"}},{"name":"alpha","description":"Alpha tool","inputSchema":{"type":"object"}}]}}`)
	e.ProcessFrame(frame)
	firstTotal := e.GetTotalTokens()
	e.ProcessFrame(frame) // Repeat must dedupe, not double-count.

	if e.GetToolCount() != 2 {
		t.Fatalf("expected 2 tools after dedup, got %d", e.GetToolCount())
	}
	if e.GetTotalTokens() != firstTotal {
		t.Fatalf("total drifted on repeated frame: first=%d second=%d", firstTotal, e.GetTotalTokens())
	}

	hashes := map[string]string{
		"alpha": "abcdef1234567890",
		"zeta":  "123456abcdef7890",
	}
	statuses := map[string]string{
		"alpha": "PINNED",
		"zeta":  "DRIFT",
	}

	table := e.FormatTableWithLock(hashes, statuses)
	alphaIdx := strings.Index(table, "alpha")
	zetaIdx := strings.Index(table, "zeta")
	if alphaIdx == -1 || zetaIdx == -1 || alphaIdx > zetaIdx {
		t.Fatalf("expected deterministic alpha-before-zeta order, got:\n%s", table)
	}
	for _, want := range []string{"~", "abcdef123456", "123456abcdef", "PINNED", "DRIFT", "est., cl100k_base"} {
		if !strings.Contains(table, want) {
			t.Errorf("expected %q in table:\n%s", want, table)
		}
	}

	rep := e.BuildReport(hashes, statuses)
	if rep.ToolCount != 2 || rep.Tokenizer != "cl100k_base" || rep.Tools[0].Name != "alpha" {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestEstimator_EmptyAndMalformed(t *testing.T) {
	e, err := NewEstimator()
	if err != nil {
		t.Fatalf("NewEstimator failed: %v", err)
	}
	e.ProcessFrame([]byte("not json"))
	e.ProcessFrame([]byte(`{"jsonrpc":"2.0","id":1,"result":{"status":"ok"}}`))
	if got := e.FormatTable(); got != "No tools found" {
		t.Fatalf("expected 'No tools found', got %q", got)
	}
	if got := formatNumber(4842); got != "4,842" {
		t.Fatalf("expected 4,842, got %q", got)
	}
	if got := formatNumber(18400); got != "18,400" {
		t.Fatalf("expected 18,400, got %q", got)
	}
}
