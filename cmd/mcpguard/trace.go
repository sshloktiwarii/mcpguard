package main

import (
	"flag"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/ledger"
	"os"
)

func runTraceVerify(args []string) int {
	fs := flag.NewFlagSet("trace-verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tracePath := fs.String("trace", "", "Path to hash-chained JSONL trace file")
	if err := fs.Parse(args); err != nil || *tracePath == "" {
		fmt.Fprintln(os.Stderr, "trace-verify: missing required --trace <path>")
		return ExitConfigOrTransportError
	}
	f, err := os.Open(*tracePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trace-verify: %v\n", err)
		return ExitConfigOrTransportError
	}
	defer f.Close()

	count, root, err := ledger.VerifyReader(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "TRACE VERIFICATION FAILED: %v\n", err)
		return ExitDriftOrBlocked
	}
	fmt.Printf("TRACE VERIFICATION PASSED: %d entries, root=%s\n", count, root)
	return ExitOK
}
