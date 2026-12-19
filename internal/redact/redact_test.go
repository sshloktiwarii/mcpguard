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

func TestRedactor_QuotedProseUppercaseURLCamelCaseAndProviders(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		name    string
		input   string
		secrets []string
	}{
		{"quoted_json_in_prose", `err {"access_token":"quoted_prose_tok_11"}`, []string{"quoted_prose_tok_11"}},
		{"uppercase_url_scheme", `{"msg":"HTTPS://api.example.com/v1?token=upper_url_tok_22"}`, []string{"upper_url_tok_22"}},
		{"camelcase_and_auth_keys", `{"accessToken":"cc_at_1","refreshToken":"cc_rt_2","clientSecret":"cc_cs_3","codeVerifier":"cc_cv_4","privateKey":"cc_pk_5","idToken":"cc_id_6","sessionToken":"cc_st_7","authToken":"cc_au_8","secretKey":"cc_sk_9","accessKey":"cc_ak_10","auth":"bare_auth_11"}`, []string{"cc_at_1", "cc_rt_2", "cc_cs_3", "cc_cv_4", "cc_pk_5", "cc_id_6", "cc_st_7", "cc_au_8", "cc_sk_9", "cc_ak_10", "bare_auth_11"}},
		{"provider_prefixes", `{"npm":"npm_1234567890abcdefghij","do":"dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","sentry":"sntrys_1234567890abcdefghij","sg":"SG.abcdefghijklmnop.1234567890abcdefghij","tw":"AC0123456789abcdef0123456789abcdef","jwt2":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NSJ9."}`, []string{"npm_1234567890abcdefghij", "dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "sntrys_1234567890abcdefghij", "SG.abcdefghijklmnop.1234567890abcdefghij", "AC0123456789abcdef0123456789abcdef", "eyJhbGciOiJub25lIn0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := string(r.Redact([]byte(tc.input)))
			for _, sec := range tc.secrets {
				if strings.Contains(out, sec) {
					t.Errorf("secret %q leaked in %s", sec, out)
				}
			}
		})
	}
}

func TestRedactor_EmptyInput(t *testing.T) {
	r := NewRedactor()
	for _, in := range [][]byte{{}, []byte("   "), []byte("\n")} {
		_ = r.Redact(in)
	}
}
