package redact

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type secretFixture struct {
	Name    string   `json:"name"`
	Input   string   `json:"input"`
	Secrets []string `json:"secrets"`
}

func TestRedactor_FixturesZeroLeaks(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "secrets", "fixtures.json"))
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var fixtures []secretFixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatalf("parse fixtures: %v", err)
	}
	if len(fixtures) < 25 {
		t.Fatalf("expected at least 25 fixtures, got %d", len(fixtures))
	}

	r := NewRedactor()
	for _, fx := range fixtures {
		t.Run(fx.Name, func(t *testing.T) {
			out := string(r.Redact([]byte(fx.Input)))
			for _, sec := range fx.Secrets {
				if strings.Contains(out, sec) {
					t.Errorf("secret %q leaked in output: %s", sec, out)
				}
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Errorf("expected [REDACTED] in output: %s", out)
			}
		})
	}
}

func TestRedactor_PreservesNonSecretsAndSortsQuery(t *testing.T) {
	r := NewRedactor()
	in := `{"total_tokens":42,"keyboard":"ok","name":"this_is_a_very_long_descriptive_tool_name_for_testing","url":"https://api.example.com?zeta=1&alpha=2&monkey=yes"}`
	out1 := string(r.Redact([]byte(in)))
	out2 := string(r.Redact([]byte(in)))
	if out1 != out2 {
		t.Fatalf("query redaction not deterministic:\n1: %s\n2: %s", out1, out2)
	}
	for _, keep := range []string{`"total_tokens":42`, `"keyboard":"ok"`, `this_is_a_very_long_descriptive_tool_name_for_testing`, `alpha=2&monkey=yes&zeta=1`} {
		if !strings.Contains(out1, keep) {
			t.Errorf("expected %q preserved in %s", keep, out1)
		}
	}
}

func TestRedactor_EmptyInput(t *testing.T) {
	r := NewRedactor()
	for _, in := range [][]byte{{}, []byte("   "), []byte("\n")} {
		_ = r.Redact(in)
	}
}
