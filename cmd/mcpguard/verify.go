package main

import (
	"flag"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"os"
)

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	urlFlag := fs.String("url", "", "HTTP/SSE endpoint URL")
	lockFile := fs.String("lock-file", "mcp.lock", "Path to mcp.lock")
	pubKeyPath := fs.String("pub-key", "", "Ed25519 public key to verify mcp.lock signature")
	format := fs.String("format", "text", "Output format: text, json, or sarif")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", `HTTP header "K: V" (repeatable)`)

	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}
	if !validFormat(*format) {
		fmt.Fprintf(os.Stderr, "verify: invalid --format %q (expected text, json, or sarif)\n", *format)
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
	if *pubKeyPath != "" {
		if err := verifyLockSignature(mgr, *pubKeyPath); err != nil {
			fmt.Fprintf(os.Stderr, "VERIFICATION FAILED: %v\n", err)
			return ExitDriftOrBlocked
		}
	}
	res, err := mgr.VerifyDetailedWithSections(data, cat.Prompts, cat.Resources)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Verify failed: %v\n", err)
		return ExitConfigOrTransportError
	}

	switch *format {
	case "json":
		if err := printJSON(os.Stdout, res); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encode JSON output: %v\n", err)
			return ExitConfigOrTransportError
		}
	case "sarif":
		if err := printJSON(os.Stdout, buildVerifySARIF(res)); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encode SARIF output: %v\n", err)
			return ExitConfigOrTransportError
		}
	default:
		if res.Passed {
			fmt.Println("VERIFICATION PASSED: All tools match mcp.lock")
		} else {
			fmt.Fprintf(os.Stderr, "VERIFICATION FAILED:\n%s\n", res.Message)
		}
	}

	if !res.Passed {
		return ExitDriftOrBlocked
	}
	return ExitOK
}

func buildVerifySARIF(res *lock.VerifyResult) map[string]interface{} {
	results := make([]map[string]interface{}, 0, len(res.Diffs)+1)
	if !res.Passed && len(res.Diffs) == 0 {
		results = append(results, map[string]interface{}{
			"ruleId":  "mcpguard/lock-missing-or-empty",
			"level":   "error",
			"message": map[string]string{"text": res.Message},
			"locations": []map[string]interface{}{
				{"physicalLocation": map[string]interface{}{"artifactLocation": map[string]string{"uri": res.LockFile}}},
			},
		})
	}
	for _, d := range res.Diffs {
		label := "Tool"
		if d.Kind == "prompt" {
			label = "Prompt"
		} else if d.Kind == "resource" {
			label = "Resource"
		}
		results = append(results, map[string]interface{}{
			"ruleId":  "mcpguard/schema-drift",
			"level":   "error",
			"message": map[string]string{"text": fmt.Sprintf("%s %q %s\n%s", label, d.Name, d.Status, d.Diff)},
			"locations": []map[string]interface{}{
				{"physicalLocation": map[string]interface{}{"artifactLocation": map[string]string{"uri": res.LockFile}}},
			},
		})
	}
	return sarifEnvelope(results)
}
