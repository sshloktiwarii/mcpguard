package ledger

import (
	"bytes"
	"strings"
	"testing"
)

func TestHashChainLedger_ValidAndTamperDetection(t *testing.T) {
	var buf bytes.Buffer
	mw := NewWriter(&buf)

	if _, err := mw.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if _, err := mw.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}` + "\n")); err != nil {
		t.Fatalf("write 2: %v", err)
	}

	count, root, err := VerifyReader(bytes.NewReader(buf.Bytes()))
	if err != nil || count != 2 || root == GenesisHash {
		t.Fatalf("expected valid 2-entry chain, got count=%d root=%s err=%v", count, root, err)
	}

	// Tampering 1 field must fail verification.
	tampered := strings.Replace(buf.String(), `"ping"`, `"pong"`, 1)
	if _, _, err := VerifyReader(strings.NewReader(tampered)); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch on tampered payload, got %v", err)
	}

	// Deleting line 1 must fail verification (sequence/genesis mismatch).
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if _, _, err := VerifyReader(strings.NewReader(lines[1] + "\n")); err == nil {
		t.Fatal("expected error when line 1 is deleted")
	}
}
