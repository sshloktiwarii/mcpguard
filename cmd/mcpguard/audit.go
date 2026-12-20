package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"github.com/sshloktiwarii/mcpguard/internal/tokens"
	"os"
)

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	urlFlag := fs.String("url", "", "HTTP/SSE endpoint URL")
	lockFile := fs.String("lock-file", "mcp.lock", "Path to mcp.lock")
	format := fs.String("format", "text", "Output format: text, json, or sarif")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", `HTTP header "K: V" (repeatable)`)

	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}
	if !validFormat(*format) {
		fmt.Fprintf(os.Stderr, "audit: invalid --format %q (expected text, json, or sarif)\n", *format)
		return ExitConfigOrTransportError
	}

	cat, err := fetchServerCatalog(*urlFlag, hdrs.headers, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}
	data := cat.Tools

	schemas, err := lock.ExtractToolsFromResponse(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}

	hashes := make(map[string]string, len(schemas))
	statuses := make(map[string]string, len(schemas))

	var pinned map[string]string
	mgr := lock.NewLockManager(*lockFile)
	if lf, loadErr := mgr.LoadLockFile(); loadErr == nil {
		pinned = make(map[string]string, len(lf.Tools))
		for _, entry := range lf.Tools {
			pinned[entry.Name] = entry.Hash
		}
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "Failed to read lock file %q: %v\n", *lockFile, loadErr)
		return ExitConfigOrTransportError
	}

	for _, s := range schemas {
		h, err := lock.HashToolSchema(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to hash tool %q: %v\n", s.Name, err)
			return ExitConfigOrTransportError
		}
		hashes[s.Name] = h
		if pinned != nil {
			if prev, exists := pinned[s.Name]; !exists {
				statuses[s.Name] = "NEW"
			} else if prev != h {
				statuses[s.Name] = "DRIFT"
			} else {
				statuses[s.Name] = "PINNED"
			}
		}
	}

	estimator, err := tokens.NewEstimator()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Token estimator init failed: %v\n", err)
		return ExitConfigOrTransportError
	}
	estimator.ProcessFrame(data)

	switch *format {
	case "json":
		if err := printJSON(os.Stdout, estimator.BuildReport(hashes, statuses)); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encode JSON output: %v\n", err)
			return ExitConfigOrTransportError
		}
	case "sarif":
		report := estimator.BuildReport(hashes, statuses)
		if err := printJSON(os.Stdout, buildAuditSARIF(report, *lockFile)); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encode SARIF output: %v\n", err)
			return ExitConfigOrTransportError
		}
	default:
		fmt.Println(estimator.FormatTableWithLock(hashes, statuses))
		if len(cat.Prompts) > 0 {
			pTok, _ := estimator.CountBytes(cat.Prompts)
			fmt.Printf("Prompts: ~%d tok (est., cl100k_base)\n", pTok)
		}
		if len(cat.Resources) > 0 {
			rTok, _ := estimator.CountBytes(cat.Resources)
			fmt.Printf("Resources: ~%d tok (est., cl100k_base)\n", rTok)
		}
	}

	return ExitOK
}

func buildAuditSARIF(report tokens.AuditReport, lockFile string) map[string]interface{} {
	results := make([]map[string]interface{}, 0)
	for _, t := range report.Tools {
		if t.Status == "DRIFT" || t.Status == "NEW" {
			level := "warning"
			if t.Status == "DRIFT" {
				level = "error"
			}
			results = append(results, map[string]interface{}{
				"ruleId":  "mcpguard/lock-status",
				"level":   level,
				"message": map[string]string{"text": fmt.Sprintf("Tool %q status=%s sha256=%s", t.Name, t.Status, t.SHA256)},
				"locations": []map[string]interface{}{
					{"physicalLocation": map[string]interface{}{"artifactLocation": map[string]string{"uri": lockFile}}},
				},
			})
		}
		if t.EstimatedTokens > 5000 {
			results = append(results, map[string]interface{}{
				"ruleId":  "mcpguard/token-bloat",
				"level":   "warning",
				"message": map[string]string{"text": fmt.Sprintf("Tool %q uses ~%d est. tokens (%s)", t.Name, t.EstimatedTokens, report.Tokenizer)},
				"locations": []map[string]interface{}{
					{"physicalLocation": map[string]interface{}{"artifactLocation": map[string]string{"uri": lockFile}}},
				},
			})
		}
	}
	return sarifEnvelope(results)
}

func sarifEnvelope(results []map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name": "mcpguard",
						"rules": []map[string]interface{}{
							{"id": "mcpguard/schema-drift", "shortDescription": map[string]string{"text": "Tool schema differs from mcp.lock"}},
							{"id": "mcpguard/lock-missing-or-empty", "shortDescription": map[string]string{"text": "Lockfile missing or empty"}},
							{"id": "mcpguard/lock-status", "shortDescription": map[string]string{"text": "Tool is unpinned or drifted"}},
							{"id": "mcpguard/token-bloat", "shortDescription": map[string]string{"text": "Tool schema exceeds 5,000 est. tokens"}},
						},
					},
				},
				"results": results,
			},
		},
	}
}
