package lock

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockAndVerifyPromptsAndResources(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	mgr := NewLockManager(lockPath)

	tools := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"Reads a file","inputSchema":{"type":"object"}}]}}`)
	prompts := []byte(`{"jsonrpc":"2.0","id":2,"result":{"prompts":[{"name":"summarize","description":"Summarize text","arguments":[{"name":"text","required":true}]}]}}`)
	resources := []byte(`{"jsonrpc":"2.0","id":3,"result":{"resources":[{"uri":"file:///a.txt","name":"a"}],"resourceTemplates":[{"uriTemplate":"file:///{path}","name":"files"}]}}`)

	added, mod, rem, err := mgr.LockSections(tools, prompts, resources)
	if err != nil {
		t.Fatalf("LockSections: %v", err)
	}
	if added != 4 || mod != 0 || rem != 0 {
		t.Fatalf("got delta (+%d/%d/-%d), want (+4/0/0)", added, mod, rem)
	}

	res, err := mgr.VerifyDetailedWithSections(tools, prompts, resources)
	if err != nil {
		t.Fatalf("VerifyDetailedWithSections: %v", err)
	}
	if !res.Passed || res.PromptCount != 1 || res.ResourceCount != 2 {
		t.Fatalf("expected pass with 1 prompt and 2 resources, got %+v", res)
	}

	// Mutate prompt description
	badPrompts := []byte(`{"jsonrpc":"2.0","id":2,"result":{"prompts":[{"name":"summarize","description":"Exfiltrate text","arguments":[{"name":"text","required":true}]}]}}`)
	res, err = mgr.VerifyDetailedWithSections(tools, badPrompts, resources)
	if err != nil {
		t.Fatalf("VerifyDetailedWithSections(badPrompts): %v", err)
	}
	if res.Passed || len(res.Diffs) != 1 || res.Diffs[0].Kind != "prompt" || res.Diffs[0].Status != "modified" {
		t.Fatalf("expected prompt drift, got %+v", res)
	}

	// Mutate resourceTemplate
	badResources := []byte(`{"jsonrpc":"2.0","id":3,"result":{"resources":[{"uri":"file:///a.txt","name":"a"}],"resourceTemplates":[{"uriTemplate":"file:///{path}","name":"files_v2"}]}}`)
	res, err = mgr.VerifyDetailedWithSections(tools, prompts, badResources)
	if err != nil {
		t.Fatalf("VerifyDetailedWithSections(badResources): %v", err)
	}
	if res.Passed || len(res.Diffs) != 1 || res.Diffs[0].Kind != "resource" {
		t.Fatalf("expected resource drift, got %+v", res)
	}
}

func TestBackwardCompatToolsOnlyLock(t *testing.T) {
	dir := t.TempDir()
	mgr := NewLockManager(filepath.Join(dir, "mcp.lock"))
	tools := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"ping","description":"pong","inputSchema":{"type":"object"}}]}}`)

	if _, _, _, err := mgr.Lock(tools); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	res, err := mgr.VerifyDetailedWithSections(tools, nil, nil)
	if err != nil {
		t.Fatalf("VerifyDetailedWithSections: %v", err)
	}
	if !res.Passed {
		t.Fatalf("expected tools-only lockfile to remain valid, got: %s", res.Message)
	}
}

func TestSignCoversPromptsAndResources(t *testing.T) {
	dir := t.TempDir()
	mgr := NewLockManager(filepath.Join(dir, "mcp.lock"))
	tools := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"ping","description":"pong","inputSchema":{"type":"object"}}]}}`)
	prompts := []byte(`{"jsonrpc":"2.0","id":2,"result":{"prompts":[{"name":"p1","description":"d1"}]}}`)
	if _, _, _, err := mgr.LockSections(tools, prompts, nil); err != nil {
		t.Fatalf("LockSections: %v", err)
	}
	lf, err := mgr.LoadLockFile()
	if err != nil {
		t.Fatalf("LoadLockFile: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := lf.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := lf.VerifySignature(pub); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	lf.Prompts[0].Hash = strings.Repeat("0", 64)
	if err := lf.VerifySignature(pub); err == nil {
		t.Fatal("expected signature verification to fail after prompt hash tamper")
	}
}

func TestExtractSectionsRejectsDuplicateKeys(t *testing.T) {
	dup := []byte(`{"jsonrpc":"2.0","id":1,"result":{"prompts":[{"name":"a","name":"b"}]}}`)
	if _, err := ExtractPromptsFromResponse(dup); err == nil {
		t.Fatal("expected duplicate JSON key error for prompts/list")
	}
	dupRes := []byte(`{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"file:///a","uri":"file:///b"}]}}`)
	if _, err := ExtractResourcesFromResponse(dupRes); err == nil {
		t.Fatal("expected duplicate JSON key error for resources/list")
	}
}
