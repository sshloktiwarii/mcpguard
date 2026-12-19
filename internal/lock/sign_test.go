package lock

import (
	"os"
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
	info, err := os.Stat(privPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected private key mode 0600, got perm=%o err=%v", info.Mode().Perm(), err)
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

	// Round-trip through SaveLockFile / LoadLockFile.
	mgr := NewLockManager(filepath.Join(dir, "mcp.lock"))
	if err := mgr.SaveLockFile(lf); err != nil {
		t.Fatalf("SaveLockFile: %v", err)
	}
	loaded, err := mgr.LoadLockFile()
	if err != nil {
		t.Fatalf("LoadLockFile: %v", err)
	}
	if err := loaded.VerifySignature(pub); err != nil {
		t.Fatalf("VerifySignature failed after round-trip: %v", err)
	}

	// Tampering hash or server must fail.
	tampered := *loaded
	tampered.Tools = []LockEntry{{Name: "read_file", Hash: "tampered"}}
	if err := tampered.VerifySignature(pub); err == nil {
		t.Fatal("tampered hash must fail VerifySignature")
	}
	tamperedServer := *loaded
	tamperedServer.Server = "evil"
	if err := tamperedServer.VerifySignature(pub); err == nil {
		t.Fatal("tampered server must fail VerifySignature")
	}

	// Wrong public key must fail.
	otherPriv := filepath.Join(dir, "other.key")
	otherPub := filepath.Join(dir, "other.pub")
	if err := GenerateKeypair(otherPriv, otherPub); err != nil {
		t.Fatalf("GenerateKeypair other: %v", err)
	}
	wrongPub, _ := LoadPublicKey(otherPub)
	if err := loaded.VerifySignature(wrongPub); err == nil {
		t.Fatal("wrong public key must fail VerifySignature")
	}

	// Malformed signature and invalid key lengths must fail cleanly.
	badSig := *loaded
	badSig.Signature = "!!!not-base64!!!"
	if err := badSig.VerifySignature(pub); err == nil {
		t.Fatal("malformed base64 signature must fail")
	}
	badKeyPath := filepath.Join(dir, "bad.pub")
	_ = os.WriteFile(badKeyPath, []byte("c2hvcnQ=\n"), 0644)
	if _, err := LoadPublicKey(badKeyPath); err == nil {
		t.Fatal("short public key must fail LoadPublicKey")
	}
	if _, err := LoadPrivateKey(badKeyPath); err == nil {
		t.Fatal("short private key must fail LoadPrivateKey")
	}
}
