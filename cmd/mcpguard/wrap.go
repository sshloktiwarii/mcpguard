package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/ledger"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"github.com/sshloktiwarii/mcpguard/internal/redact"
	"github.com/sshloktiwarii/mcpguard/internal/sandbox"
	"github.com/sshloktiwarii/mcpguard/internal/transport"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	tracePath := fs.String("trace", "", "Write redacted JSONL trace to file")
	hashChainTrace := fs.Bool("hash-chain", false, "Chain trace entries with a sequential SHA-256 hash chain")
	merkleTrace := fs.Bool("merkle", false, "Deprecated alias for --hash-chain")
	warnDestructive := fs.Bool("warn-destructive", false, "Warn on stderr for best-effort destructive command regexes in tools/call")
	blockDestructive := fs.Bool("block-destructive", false, "Deprecated: best-effort regex blocking in outbound tools/call")
	slimMode := fs.Bool("slim", false, "Expose only search_tools and call_tool")
	redactIO := fs.Bool("redact-io", false, "Redact secrets in live forwarded JSON-RPC payloads")
	sandboxMode := fs.Bool("sandbox", false, "Run stdio server inside macOS Seatbelt (sandbox-exec) or Linux bubblewrap (bwrap) sandbox")
	pubKeyPath := fs.String("pub-key", "", "Ed25519 public key to verify mcp.lock signature")
	allowlist := fs.String("allow", "", "Comma-separated tool allowlist")
	configPath := fs.String("config", "", "Path to multi-server mcpServers JSON config")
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
		if *merkleTrace && !*hashChainTrace {
			fmt.Fprintln(os.Stderr, "warning: --merkle is deprecated; use --hash-chain")
		}
		if *hashChainTrace || *merkleTrace {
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
	gate.SetWarnDestructive(*warnDestructive)
	if *blockDestructive {
		fmt.Fprintln(os.Stderr, "warning: --block-destructive is deprecated and best-effort only; use --warn-destructive")
	}
	gate.SetBlockDestructive(*blockDestructive)
	gate.SetSlim(*slimMode)
	if *redactIO {
		gate.SetRedactIO(redact.NewRedactor())
	}
	opts := []transport.Option{
		transport.WithClientOut(os.Stdout),
		transport.WithStderrOut(os.Stderr),
		transport.WithGate(gate),
		transport.WithFrameChannel(false),
	}

	if *configPath != "" {
		cfg, cfgErr := transport.LoadMultiServerConfig(*configPath)
		if cfgErr != nil {
			fmt.Fprintf(os.Stderr, "Failed to load --config %q: %v\n", *configPath, cfgErr)
			return ExitConfigOrTransportError
		}
		return runMultiWrap(ctx, cfg, gate, traceWriter, *sandboxMode, os.Stdin, os.Stdout)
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
