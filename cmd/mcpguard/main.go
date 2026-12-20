package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sshloktiwarii/mcpguard/internal/redact"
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
  trace-verify Verify a hash-chained JSONL trace created with --hash-chain
  keygen       Generate an Ed25519 keypair for signing mcp.lock

Flags:
  --trace <path>      Write redacted JSONL trace to file (mode 0600)
  --hash-chain        Chain trace entries with a sequential SHA-256 hash chain (wrap only)
  --warn-destructive  Warn on stderr for best-effort destructive command regexes in tools/call (wrap only, off by default)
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
