package lock

import "testing"

func FuzzDecodeStrictJSON(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[true,null,"hi"]}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := DecodeStrictJSON(data)
		if err != nil {
			return
		}
		_, _ = CanonicalizeJSON(v)
	})
}

func FuzzCanonicalizeJSON(f *testing.F) {
	f.Add([]byte(`{"z":1,"a":{"d":4,"c":3}}`))
	f.Add([]byte(`[1.5, -0.0, "hello\nworld"]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := DecodeStrictJSON(data)
		if err != nil {
			return
		}
		out1, err := CanonicalizeJSON(v)
		if err != nil {
			return
		}
		v2, err := DecodeStrictJSON(out1)
		if err != nil {
			t.Fatalf("canonical output is not valid strict JSON: %v (%q)", err, out1)
		}
		out2, err := CanonicalizeJSON(v2)
		if err != nil {
			t.Fatalf("re-canonicalize failed: %v", err)
		}
		if string(out1) != string(out2) {
			t.Fatalf("canonicalization not idempotent:\n1: %s\n2: %s", out1, out2)
		}
	})
}
