package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sshloktiwarii/mcpguard/internal/ledger"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"github.com/sshloktiwarii/mcpguard/internal/redact"
	"github.com/sshloktiwarii/mcpguard/internal/sandbox"
	"github.com/sshloktiwarii/mcpguard/internal/tokens"
	"github.com/sshloktiwarii/mcpguard/internal/transport"
)

const (
	mcpProtocolVersion = "2024-11-05"
	maxPaginationPages = 100
	defaultRPCTimeout  = 30 * time.Second
)

type headerFlags struct {
	headers http.Header
}

func (h *headerFlags) String() string {
	return ""
}

func (h *headerFlags) Set(val string) error {
	idx := strings.IndexByte(val, ':')
	if idx <= 0 {
		return fmt.Errorf("invalid header %q (expected \"Key: Value\")", val)
	}
	k := strings.TrimSpace(val[:idx])
	v := strings.TrimSpace(val[idx+1:])
	if k == "" {
		return fmt.Errorf("invalid header %q (empty key)", val)
	}
	if h.headers == nil {
		h.headers = make(http.Header)
	}
	h.headers.Add(k, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(ExitConfigOrTransportError)
	}

	command := os.Args[1]
	args := os.Args[2:]

	switch command {
	case "wrap":
		os.Exit(runWrap(args))
	case "lock":
		os.Exit(runLock(args))
	case "verify":
		os.Exit(runVerify(args))
	case "audit":
		os.Exit(runAudit(args))
	case "init":
		os.Exit(runInit(args))
	case "trace-verify":
		os.Exit(runTraceVerify(args))
	case "keygen":
		os.Exit(runKeygen(args))
	case "help", "-h", "--help":
		printUsage()
		os.Exit(ExitOK)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", command)
		printUsage()
		os.Exit(ExitConfigOrTransportError)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `mcpguard - MCP server guard: audit, pin, filter, and redact

Usage:
  mcpguard <command> [flags] -- <cmd> [args...]
  mcpguard <command> [flags] --url <http-url>

Commands:
  wrap    Transparent proxy for MCP servers (stdio or HTTP/SSE)
  lock    Generate or update mcp.lock from tools/list
  verify  Verify tools/list against mcp.lock (CI gate)
  audit        Print token usage estimate for tools/list (exits 0; use verify to gate CI)
  init         Auto-wrap Claude Desktop, Cursor, or VS Code MCP JSON configs
  trace-verify Verify a Merkle-chained JSONL trace created with --merkle
  keygen       Generate an Ed25519 keypair for signing mcp.lock

Flags:
  --trace <path>      Write redacted JSONL trace to file (mode 0600)
  --merkle            Chain trace entries with SHA-256 Merkle proofs (wrap only)
  --block-destructive Block destructive shell commands in tools/call (wrap only)
  --slim              Expose only search_tools and call_tool (wrap only)
  --sandbox           Run stdio MCP server inside macOS Seatbelt sandbox (wrap only)
  --sign-key <path>   Ed25519 private key to sign mcp.lock (lock only)
  --pub-key <path>    Ed25519 public key to verify mcp.lock signature (verify, wrap)
  --allow <list>      Comma-separated tool allowlist (wrap only)
  --url <url>         HTTP/SSE endpoint URL (alternative to -- <cmd>)
  --lock-file <path>  Path to mcp.lock (default: ./mcp.lock)
  --header "K: V"     HTTP header (repeatable)
  --update <tool>     Update only the named tool in mcp.lock (lock only)
  --format <fmt>      Output format: text, json, or sarif (verify, audit)
  --config <path>     MCP client JSON config path (init only)
  --bin <path>        Explicit mcpguard binary path (init only)
  --lock              Create per-server lockfiles and wire --lock-file (init only)
  --undo              Restore config from .mcpguard.bak (init only)
  --dry-run           Preview config changes without writing (init only)

Exit Codes:
  0  OK
  1  Drift detected, lockfile missing/empty, or policy blocked
  2  Configuration or transport error

Examples:
  mcpguard audit -- npx @modelcontextprotocol/server-filesystem /tmp
  mcpguard audit --lock-file mcp.lock --format json -- python -m my_mcp_server
  mcpguard lock -- python -m my_mcp_server
  mcpguard lock --update read_file -- python -m my_mcp_server
  mcpguard verify --format sarif --header "Authorization: Bearer $TOKEN" --url https://api.example.com/mcp
  mcpguard wrap --allow read_file --trace trace.jsonl -- python -m my_mcp_server
`)
}

func parseAllowlist(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, a := range strings.Split(raw, ",") {
		a = strings.TrimSpace(a)
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func serverIdentity(urlFlag string, cmdArgs []string) string {
	if urlFlag != "" {
		return string(redact.NewRedactor().Redact([]byte(urlFlag)))
	}
	return strings.Join(cmdArgs, " ")
}

func openTraceFile(path string) (*os.File, error) {
	if path == "" {
		return nil, nil
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	tracePath := fs.String("trace", "", "Write redacted JSONL trace to file")
	merkleTrace := fs.Bool("merkle", false, "Chain trace entries with SHA-256 Merkle proofs")
	blockDestructive := fs.Bool("block-destructive", false, "Block destructive commands in outbound tools/call")
	slimMode := fs.Bool("slim", false, "Expose only search_tools and call_tool")
	sandboxMode := fs.Bool("sandbox", false, "Run stdio server inside macOS Seatbelt sandbox")
	pubKeyPath := fs.String("pub-key", "", "Ed25519 public key to verify mcp.lock signature")
	allowlist := fs.String("allow", "", "Comma-separated tool allowlist")
	urlFlag := fs.String("url", "", "HTTP/SSE endpoint URL")
	lockFile := fs.String("lock-file", "mcp.lock", "Path to mcp.lock")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", `HTTP header "K: V" (repeatable)`)

	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}

	traceFile, err := openTraceFile(*tracePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open trace file: %v\n", err)
		return ExitConfigOrTransportError
	}
	if traceFile != nil {
		defer traceFile.Close()
	}

	var traceWriter io.Writer
	if traceFile != nil {
		if *merkleTrace {
			traceWriter = ledger.NewWriter(traceFile)
		} else {
			traceWriter = traceFile
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	explicitLock := flagWasSet(fs, "lock-file")
	if !explicitLock {
		if _, statErr := os.Stat(*lockFile); errors.Is(statErr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "[mcpguard] warning: %s not found; schema pinning disabled until you run `mcpguard lock` or pass --lock-file\n", *lockFile)
		}
	}
	lockMgr := lock.NewLockManager(*lockFile)
	lockMgr.SetServer(serverIdentity(*urlFlag, fs.Args()))
	if *pubKeyPath != "" {
		if err := verifyLockSignature(lockMgr, *pubKeyPath); err != nil {
			fmt.Fprintf(os.Stderr, "LOCK SIGNATURE ERROR: %v\n", err)
			return ExitDriftOrBlocked
		}
	}
	gate := transport.NewPolicyGate(lockMgr, explicitLock, parseAllowlist(*allowlist))
	gate.SetBlockDestructive(*blockDestructive)
	gate.SetSlim(*slimMode)
	opts := []transport.Option{
		transport.WithClientOut(os.Stdout),
		transport.WithStderrOut(os.Stderr),
		transport.WithGate(gate),
		transport.WithFrameChannel(false),
	}

	var trans transport.Transport
	if *urlFlag != "" {
		trans, err = transport.NewSSETransport(*urlFlag, hdrs.headers, traceWriter, opts...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create SSE transport: %v\n", err)
			return ExitConfigOrTransportError
		}
	} else {
		remaining := fs.Args()
		if len(remaining) == 0 {
			fmt.Fprintln(os.Stderr, "wrap: missing command after --")
			return ExitConfigOrTransportError
		}
		// Leave cmd.Stderr unset so StdioTransport can attach StderrPipe and redact output.
		var cmd *exec.Cmd
		if *sandboxMode {
			cmd, err = sandbox.WrapCommand(ctx, remaining)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Sandbox failed: %v\n", err)
				return ExitConfigOrTransportError
			}
		} else {
			cmd = exec.CommandContext(ctx, remaining[0], remaining[1:]...)
		}
		trans = transport.NewStdioTransport(&transport.RealCommand{Cmd: cmd}, traceWriter, opts...)
	}

	if err := trans.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Transport start failed: %v\n", err)
		return ExitConfigOrTransportError
	}

	stdinDone := make(chan error, 1)
	go func() {
		reader := bufio.NewReaderSize(os.Stdin, 64*1024)
		for {
			line, readErr := transport.ReadLineBounded(reader, transport.DefaultMaxFrameBytes)
			if len(line) > 0 {
				if _, wErr := trans.Write(line); wErr != nil {
					stdinDone <- wErr
					return
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					stdinDone <- nil
					return
				}
				stdinDone <- readErr
				return
			}
		}
	}()

	var runErr error
	killedBySignal := false
	select {
	case <-ctx.Done():
		killedBySignal = true
	case <-trans.Done():
		runErr = trans.Err()
	case err := <-stdinDone:
		if err != nil {
			runErr = err
			cancel()
		} else {
			if hc, ok := trans.(interface{ CloseStdin() error }); ok {
				_ = hc.CloseStdin()
			}
			select {
			case <-trans.Done():
				runErr = trans.Err()
			case <-ctx.Done():
				killedBySignal = true
			}
		}
	}

	// Wait for clean child exit before canceling CommandContext, avoiding spurious "context canceled".
	closeErr := trans.Close()
	cancel()

	if df, ok := trans.(interface{ DroppedFrames() uint64 }); ok {
		if n := df.DroppedFrames(); n > 0 {
			fmt.Fprintf(os.Stderr, "[mcpguard] warning: %d tee frame(s) dropped due to slow observer/trace writer\n", n)
		}
	}

	if traceWriter != nil {
		if stats := gate.Telemetry(); len(stats) > 0 {
			summary, err := json.Marshal(map[string]interface{}{
				"type":      "mcpguard_telemetry",
				"telemetry": stats,
			})
			if err == nil {
				_, _ = fmt.Fprintf(traceWriter, "%s\n", redact.NewRedactor().Redact(summary))
			}
		}
	}
	if runErr == nil && !killedBySignal {
		runErr = closeErr
	}
	if runErr == nil && !killedBySignal {
		runErr = trans.Err()
	}

	if runErr != nil {
		var driftErr *transport.DriftError
		if errors.As(runErr, &driftErr) {
			fmt.Fprintf(os.Stderr, "%s\n", driftErr.Error())
			return ExitDriftOrBlocked
		}
		fmt.Fprintf(os.Stderr, "wrap failed: %v\n", runErr)
		return ExitConfigOrTransportError
	}
	return ExitOK
}

func runTraceVerify(args []string) int {
	fs := flag.NewFlagSet("trace-verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tracePath := fs.String("trace", "", "Path to Merkle-chained JSONL trace file")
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

	data, err := fetchToolsList(*urlFlag, hdrs.headers, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}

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

	added, modified, removed, err := mgr.Lock(data)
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

	data, err := fetchToolsList(*urlFlag, hdrs.headers, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}

	mgr := lock.NewLockManager(*lockFile)
	mgr.SetServer(serverIdentity(*urlFlag, fs.Args()))
	if *pubKeyPath != "" {
		if err := verifyLockSignature(mgr, *pubKeyPath); err != nil {
			fmt.Fprintf(os.Stderr, "VERIFICATION FAILED: %v\n", err)
			return ExitDriftOrBlocked
		}
	}
	res, err := mgr.VerifyDetailed(data)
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

	data, err := fetchToolsList(*urlFlag, hdrs.headers, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get tools/list: %v\n", err)
		return ExitConfigOrTransportError
	}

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
	}

	return ExitOK
}

func validFormat(f string) bool {
	return f == "text" || f == "json" || f == "sarif"
}

func printJSON(w io.Writer, v interface{}) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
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
		results = append(results, map[string]interface{}{
			"ruleId":  "mcpguard/schema-drift",
			"level":   "error",
			"message": map[string]string{"text": fmt.Sprintf("Tool %q %s\n%s", d.Name, d.Status, d.Diff)},
			"locations": []map[string]interface{}{
				{"physicalLocation": map[string]interface{}{"artifactLocation": map[string]string{"uri": res.LockFile}}},
			},
		})
	}
	return sarifEnvelope(results)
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

func fetchToolsList(urlFlag string, headers http.Header, cmdArgs []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()

	if urlFlag != "" {
		return fetchToolsListHTTP(ctx, urlFlag, headers)
	}
	if len(cmdArgs) == 0 {
		return nil, errors.New("missing command after -- (or use --url)")
	}
	return fetchToolsListStdio(ctx, cmdArgs)
}

func initRequestJSON(id int) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcpguard",
				"version": "1.0.0",
			},
		},
	})
	return b
}

func initializedNotifJSON() []byte {
	return []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
}

func toolsListRequestJSON(id int, cursor string) []byte {
	params := map[string]interface{}{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/list",
		"params":  params,
	})
	return b
}

func mergeToolsPages(pages [][]byte) ([]byte, error) {
	merged := make([]interface{}, 0)
	for _, page := range pages {
		// Decode strictly so duplicate JSON keys are rejected and large numbers keep exact precision.
		decoded, err := lock.DecodeStrictJSON(page)
		if err != nil {
			return nil, fmt.Errorf("parse tools/list page: %w", err)
		}
		msg, ok := decoded.(map[string]interface{})
		if !ok {
			return nil, errors.New("tools/list response must be a JSON object")
		}
		if errObj, hasErr := msg["error"]; hasErr && errObj != nil {
			return nil, fmt.Errorf("server returned JSON-RPC error: %v", errObj)
		}
		res, ok := msg["result"].(map[string]interface{})
		if !ok {
			return nil, errors.New("tools/list response missing result object")
		}
		tools, ok := res["tools"].([]interface{})
		if !ok {
			return nil, errors.New("tools/list response missing tools array")
		}
		merged = append(merged, tools...)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]interface{}{
			"tools": merged,
		},
	}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func matchResponseID(line []byte, wantID int) (bool, error) {
	var probe struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return false, nil
	}
	if len(probe.ID) == 0 || (len(probe.Result) == 0 && len(probe.Error) == 0) {
		return false, nil
	}
	var gotID int
	if err := json.Unmarshal(probe.ID, &gotID); err != nil || gotID != wantID {
		return false, nil
	}
	if len(probe.Error) > 0 && string(probe.Error) != "null" {
		return true, fmt.Errorf("server returned JSON-RPC error: %s", string(probe.Error))
	}
	return true, nil
}

func readStdioResponseForID(r *bufio.Reader, wantID int) ([]byte, error) {
	for {
		line, err := transport.ReadLineBounded(r, transport.DefaultMaxFrameBytes)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		matched, rpcErr := matchResponseID(line, wantID)
		if matched {
			if rpcErr != nil {
				return nil, rpcErr
			}
			cp := make([]byte, len(line))
			copy(cp, line)
			return cp, nil
		}
	}
}

func fetchToolsListStdio(ctx context.Context, cmdArgs []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	redactor := redact.NewRedactor()

	var stderrBuf bytes.Buffer
	stderrLW := transport.NewLockedWriter(&stderrBuf)
	cmd.Stderr = stderrLW

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	reader := bufio.NewReaderSize(stdout, 64*1024)
	sendLine := func(b []byte) error {
		_, wErr := stdin.Write(append(b, '\n'))
		return wErr
	}
	formatErr := func(op string, err error) error {
		// Copy stderr after process exit to avoid racing with cmd.Stderr writes.
		_ = cmd.Wait()
		if stderrBuf.Len() > 0 {
			return fmt.Errorf("%s: %w (stderr: %s)", op, err, strings.TrimSpace(string(redactor.Redact(stderrBuf.Bytes()))))
		}
		return fmt.Errorf("%s: %w", op, err)
	}

	if err := sendLine(initRequestJSON(1)); err != nil {
		return nil, formatErr("send initialize", err)
	}
	if _, err := readStdioResponseForID(reader, 1); err != nil {
		return nil, formatErr("read initialize response", err)
	}
	if err := sendLine(initializedNotifJSON()); err != nil {
		return nil, formatErr("send notifications/initialized", err)
	}

	var pages [][]byte
	seenCursors := make(map[string]struct{})
	cursor := ""
	nextID := 2

	for page := 0; page < maxPaginationPages; page++ {
		if err := sendLine(toolsListRequestJSON(nextID, cursor)); err != nil {
			return nil, formatErr("send tools/list", err)
		}
		resp, err := readStdioResponseForID(reader, nextID)
		if err != nil {
			return nil, formatErr("read tools/list response", err)
		}
		pages = append(pages, resp)

		nextCursor := lock.ExtractNextCursor(resp)
		if nextCursor == "" {
			break
		}
		if _, dup := seenCursors[nextCursor]; dup {
			return nil, fmt.Errorf("tools/list pagination loop detected for cursor %q", nextCursor)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
		nextID++
		if page == maxPaginationPages-1 {
			return nil, fmt.Errorf("tools/list exceeded max pagination limit (%d pages)", maxPaginationPages)
		}
	}

	return mergeToolsPages(pages)
}

func fetchToolsListHTTP(ctx context.Context, rawURL string, headers http.Header) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}

	client := &http.Client{
		Timeout:       defaultRPCTimeout,
		CheckRedirect: transport.SameOriginCheckRedirect(u),
	}
	redactor := redact.NewRedactor()
	sessionID := ""

	postRPC := func(payload []byte, wantID int, allowEmpty bool) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		for k, vals := range headers {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if sessionID != "" && req.Header.Get("Mcp-Session-Id") == "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("HTTP %s: %s", resp.Status, redactor.Redact(snippet))
		}
		if allowEmpty && (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent) {
			return nil, nil
		}

		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/event-stream") {
			var found []byte
			var foundErr error
			err := transport.ReadSSEStream(resp.Body, transport.DefaultMaxFrameBytes, func(_, data string) error {
				if allowEmpty {
					return nil
				}
				matched, rpcErr := matchResponseID([]byte(data), wantID)
				if matched {
					if rpcErr != nil {
						foundErr = rpcErr
					} else {
						found = []byte(data)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			if foundErr != nil {
				return nil, foundErr
			}
			if allowEmpty {
				return nil, nil
			}
			if len(found) == 0 {
				return nil, fmt.Errorf("SSE response did not contain JSON-RPC id %d", wantID)
			}
			return found, nil
		}

		body, err := transport.ReadBoundedBody(resp.Body, transport.DefaultMaxFrameBytes)
		if err != nil {
			return nil, err
		}
		if allowEmpty {
			return nil, nil
		}
		matched, rpcErr := matchResponseID(body, wantID)
		if rpcErr != nil {
			return nil, rpcErr
		}
		if !matched {
			return nil, fmt.Errorf("HTTP response missing JSON-RPC result for id %d", wantID)
		}
		return body, nil
	}

	if _, err := postRPC(initRequestJSON(1), 1, false); err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	if _, err := postRPC(initializedNotifJSON(), 0, true); err != nil {
		return nil, fmt.Errorf("notifications/initialized: %w", err)
	}

	var pages [][]byte
	seenCursors := make(map[string]struct{})
	cursor := ""
	nextID := 2

	for page := 0; page < maxPaginationPages; page++ {
		resp, err := postRPC(toolsListRequestJSON(nextID, cursor), nextID, false)
		if err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		pages = append(pages, resp)

		nextCursor := lock.ExtractNextCursor(resp)
		if nextCursor == "" {
			break
		}
		if _, dup := seenCursors[nextCursor]; dup {
			return nil, fmt.Errorf("tools/list pagination loop detected for cursor %q", nextCursor)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
		nextID++
		if page == maxPaginationPages-1 {
			return nil, fmt.Errorf("tools/list exceeded max pagination limit (%d pages)", maxPaginationPages)
		}
	}

	return mergeToolsPages(pages)
}
