package redact

import "testing"

func FuzzRedact(f *testing.F) {
	r := NewRedactor()
	f.Add([]byte(`{"api_key":"sk-1234567890abcdef1234567890abcdef"}`))
	f.Add([]byte(`https://user:pass@example.com/path?token=secret&redirect_uri=https://evil.test?code=abc`))
	f.Add([]byte(`[{"authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.a.b"}]`))
	f.Add([]byte(`plain text without secrets`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = r.Redact(data)
	})
}
