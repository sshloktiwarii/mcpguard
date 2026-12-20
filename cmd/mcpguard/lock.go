package main

import (
	"flag"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"os"
)

func verifyLockSignature(mgr *lock.LockManager, pubPath string) error {
	pub, err := lock.LoadPublicKey(pubPath)
	if err != nil {
		return err
	}
	lf, err := mgr.LoadLockFile()
	if err != nil {
		return err
	}
	return lf.VerifySignature(pub)
}

func runKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outPrefix := fs.String("out", "mcpguard", "Output path prefix (<prefix>.key and <prefix>.pub)")
	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}
	privPath := *outPrefix + ".key"
	pubPath := *outPrefix + ".pub"
	if err := lock.GenerateKeypair(privPath, pubPath); err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		return ExitConfigOrTransportError
	}
	fmt.Printf("Generated Ed25519 keypair: %s (private, 0600), %s (public)\n", privPath, pubPath)
	return ExitOK
}

func runLock(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	urlFlag := fs.String("url", "", "HTTP/SSE endpoint URL")
	lockFile := fs.String("lock-file", "mcp.lock", "Path to mcp.lock")
	updateTool := fs.String("update", "", "Update only the named tool in mcp.lock")
	signKeyPath := fs.String("sign-key", "", "Ed25519 private key path to sign mcp.lock")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", `HTTP header "K: V" (repeatable)`)

	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}

	cat, err := fetchServerCatalog(*urlFlag, hdrs.headers, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}
	data := cat.Tools

	mgr := lock.NewLockManager(*lockFile)
	mgr.SetServer(serverIdentity(*urlFlag, fs.Args()))
	if *updateTool != "" {
		modified, err := mgr.LockUpdate(data, *updateTool)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Lock update failed: %v\n", err)
			return ExitConfigOrTransportError
		}
		if *signKeyPath != "" {
			if err := signLockFile(mgr, *signKeyPath); err != nil {
				fmt.Fprintf(os.Stderr, "Sign failed: %v\n", err)
				return ExitConfigOrTransportError
			}
		}
		if modified {
			fmt.Printf("mcp.lock updated tool %q\n", *updateTool)
		} else {
			fmt.Printf("mcp.lock tool %q unchanged\n", *updateTool)
		}
		return ExitOK
	}

	added, modified, removed, err := mgr.LockSections(data, cat.Prompts, cat.Resources)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lock failed: %v\n", err)
		return ExitConfigOrTransportError
	}
	if *signKeyPath != "" {
		if err := signLockFile(mgr, *signKeyPath); err != nil {
			fmt.Fprintf(os.Stderr, "Sign failed: %v\n", err)
			return ExitConfigOrTransportError
		}
	}

	fmt.Printf("mcp.lock updated: +%d added, %d modified, %d removed\n", added, modified, removed)
	return ExitOK
}

func signLockFile(mgr *lock.LockManager, privPath string) error {
	priv, err := lock.LoadPrivateKey(privPath)
	if err != nil {
		return err
	}
	lf, err := mgr.LoadLockFile()
	if err != nil {
		return err
	}
	if err := lf.Sign(priv); err != nil {
		return err
	}
	return mgr.SaveLockFile(lf)
}
