package lock

import (
	"path/filepath"
	"testing"
)

func TestLockfileEd25519SignAndVerify(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "mcp.key")
	pubPath := filepath.Join(dir, "mcp.pub")

	if err := GenerateKeypair(privPath, pubPath); err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}

	lf := &LockFile{
		Version: "1",
		Server:  "mock",
		Tools:   []LockEntry{{Name: "read_file", Hash: "abc123"}},
	}
	if err := lf.VerifySignature(pub); err == nil {
		t.Fatal("unsigned lockfile must fail VerifySignature")
	}
	if err := lf.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := lf.VerifySignature(pub); err != nil {
		t.Fatalf("VerifySignature failed on valid signature: %v", err)
	}

	// Tampering any hash must break verification.
	lf.Tools[0].Hash = "tampered"
	if err := lf.VerifySignature(pub); err == nil {
		t.Fatal("tampered lockfile must fail VerifySignature")
	}
}
