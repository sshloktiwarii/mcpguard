package lock

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// GenerateKeypair creates a base64-encoded Ed25519 keypair at privPath (0600) and pubPath (0644).
func GenerateKeypair(privPath, pubPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	if err := os.WriteFile(privPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

// LoadPrivateKey reads a base64-encoded Ed25519 private key from path.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode private key %q: %w", path, err)
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length %d", len(b))
	}
	return ed25519.PrivateKey(b), nil
}

// LoadPublicKey reads a base64-encoded Ed25519 public key from path.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode public key %q: %w", path, err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func (lf *LockFile) signingPayload() ([]byte, error) {
	tools := make([]interface{}, 0, len(lf.Tools))
	for _, t := range lf.Tools {
		tools = append(tools, map[string]interface{}{
			"name": t.Name,
			"hash": t.Hash,
		})
	}
	obj := map[string]interface{}{
		"version": lf.Version,
		"server":  lf.Server,
		"tools":   tools,
	}
	if len(lf.Prompts) > 0 {
		prompts := make([]interface{}, 0, len(lf.Prompts))
		for _, p := range lf.Prompts {
			prompts = append(prompts, map[string]interface{}{
				"name": p.Name,
				"hash": p.Hash,
			})
		}
		obj["prompts"] = prompts
	}
	if len(lf.Resources) > 0 {
		resources := make([]interface{}, 0, len(lf.Resources))
		for _, r := range lf.Resources {
			resources = append(resources, map[string]interface{}{
				"name": r.Name,
				"hash": r.Hash,
			})
		}
		obj["resources"] = resources
	}
	if lf.KeyID != "" {
		obj["key_id"] = lf.KeyID
	}
	if lf.SignedAt != "" {
		obj["signed_at"] = lf.SignedAt
	}
	if lf.ExpiresAt != "" {
		obj["expires_at"] = lf.ExpiresAt
	}
	return CanonicalizeJSON(obj)
}

// KeyFingerprint returns the first 16 hex chars of SHA-256(pub).
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Sign signs the lock file's canonical payload (including optional key_id, signed_at, expires_at) with priv.
func (lf *LockFile) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	if lf.KeyID == "" {
		lf.KeyID = KeyFingerprint(pub)
	}
	if lf.SignedAt == "" {
		lf.SignedAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := lf.signingPayload()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	lf.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifySignature verifies the lock file's Ed25519 signature against pub and checks expires_at if set.
func (lf *LockFile) VerifySignature(pub ed25519.PublicKey) error {
	if lf.Signature == "" {
		return errors.New("lock file is unsigned")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	if lf.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, lf.ExpiresAt)
		if err != nil {
			return fmt.Errorf("invalid expires_at %q: %w", lf.ExpiresAt, err)
		}
		if time.Now().UTC().After(exp) {
			return fmt.Errorf("lock file signature expired at %s", lf.ExpiresAt)
		}
	}
	sig, err := base64.StdEncoding.DecodeString(lf.Signature)
	if err != nil {
		return fmt.Errorf("decode lock signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("invalid lock signature length")
	}
	payload, err := lf.signingPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("lock file signature verification failed")
	}
	return nil
}
