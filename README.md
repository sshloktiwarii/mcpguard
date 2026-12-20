# mcpguard

[![CI](https://github.com/sshloktiwarii/mcpguard/actions/workflows/ci.yml/badge.svg)](https://github.com/sshloktiwarii/mcpguard/actions/workflows/ci.yml)
[![Release](https://github.com/sshloktiwarii/mcpguard/actions/workflows/release.yml/badge.svg)](https://github.com/sshloktiwarii/mcpguard/actions/workflows/release.yml)

Local Go proxy for Model Context Protocol (MCP) servers over stdio, SSE, and Streamable HTTP. It has no cloud relay, telemetry, or external runtime dependencies.

```text
$ mcpguard audit -- npx -y @modelcontextprotocol/server-filesystem /tmp
Total: ~4,842 tok (est., cl100k_base) across 18 tools

$ mcpguard verify -- npx -y @modelcontextprotocol/server-filesystem /tmp
# 1-word edit in description -> exits 1 (schema drift detected)

$ mcpguard wrap --slim -- npx -y @modelcontextprotocol/server-filesystem /tmp
# exposes only search_tools + call_tool at startup
```

<!-- Optional terminal demo: drop a recorded GIF at docs/demo.gif and reference it here. -->

It does five things:

- Audits startup tool-schema token cost using `cl100k_base` (labeled as `~` estimates) with short SHA-256 digests and lock status.
- Pins `{name, title, description, inputSchema, outputSchema, annotations, _meta}` with RFC 8785 (JCS) canonical JSON and SHA-256 in `mcp.lock`, with optional Ed25519 signing.
- Enforces `--allow` on both `tools/list` responses and outbound `tools/call` requests, with optional `--sandbox` using macOS Seatbelt (`sandbox-exec`) or Linux bubblewrap (`bwrap`); network egress is not restricted by default.
- Redacts secrets in headers, URLs (queries, fragments, userinfo, nested `redirect_uri`), JSON batch arrays, known token prefixes, PEM keys, and high-entropy strings before writing `--trace` logs (`0600`) or child stderr, plus opt-in `--redact-io` for live JSON-RPC payloads.
- Supports `--slim` mode to replace `tools/list` with `search_tools` and `call_tool` on startup, and opt-in `--warn-destructive` (best-effort regex warning on stderr, off by default, not a security boundary).

## Install

Download static binaries for macOS, Linux, and Windows (`amd64` and `arm64`) from [GitHub Releases](https://github.com/sshloktiwarii/mcpguard/releases), or build from source with Go 1.25+:

```bash
go build -o mcpguard ./cmd/mcpguard
```

## Usage

```bash
# Audit startup token cost (exits 0; use verify to gate CI)
mcpguard audit --lock-file mcp.lock -- python -m my_mcp_server
mcpguard audit --format json --lock-file mcp.lock -- python -m my_mcp_server

# Pin tool schemas atomically to mcp.lock (supports nextCursor pagination)
mcpguard lock -- python -m my_mcp_server
mcpguard lock --update read_file -- python -m my_mcp_server

# Verify tools/list against mcp.lock (exits 1 on drift or missing/empty lockfile)
mcpguard verify --format sarif --header "Authorization: Bearer $TOKEN" --url https://api.example.com/mcp

# Generate Ed25519 keys, sign mcp.lock, and verify the signature
mcpguard keygen --out mcpguard
mcpguard lock --sign-key mcpguard.key -- python -m my_mcp_server
mcpguard verify --pub-key mcpguard.pub -- python -m my_mcp_server

# Wrap Claude Desktop, Cursor, or VS Code MCP configs (writes a .mcpguard.bak backup)
mcpguard init --dry-run
mcpguard init --lock
mcpguard init --bin /usr/local/bin/mcpguard --config ~/.cursor/mcp.json
mcpguard init --undo

# Run the proxy with allowlisting, slim mode, live redaction, and hash-chained tracing
mcpguard wrap --slim --allow read_file --redact-io --warn-destructive --trace trace.jsonl --hash-chain -- python -m my_mcp_server
# Sandbox stdio servers with macOS Seatbelt (sandbox-exec) or Linux bubblewrap (bwrap); network egress is not restricted by default
mcpguard wrap --sandbox -- npx -y @modelcontextprotocol/server-filesystem /tmp
mcpguard trace-verify --trace trace.jsonl
```

## Sample audit output

`mcpguard audit -- npx -y @modelcontextprotocol/server-filesystem /tmp`

```text
TOOL                      | EST. TOKENS (cl100k_base) | SHA-256      | STATUS
--------------------------|---------------------------|--------------|-------
append_file               |                      ~258 | 6ae8b2cb5e21 | OK
copy_file                 |                      ~205 | 9acfaef32ae2 | OK
create_directory          |                      ~206 | fd9b667e92be | OK
delete_directory          |                      ~224 | ad043f77c357 | OK
delete_file               |                      ~220 | 65ae61877a54 | OK
directory_tree            |                      ~385 | 16c06e9c19fb | OK
edit_file                 |                      ~483 | a0c4132436e5 | OK
get_file_info             |                      ~196 | 0e61fbcad27f | OK
list_allowed_directories  |                      ~154 | f3b56bff4ea4 | OK
list_directory            |                      ~236 | 3b4bbbd0e1b4 | OK
list_directory_with_sizes |                      ~272 | 994278959c11 | OK
move_file                 |                      ~243 | 15171f38a47a | OK
read_file                 |                      ~237 | 0e9babed8e13 | OK
read_media_file           |                      ~366 | 764a0cefb130 | OK
read_multiple_files       |                      ~214 | c7f1382cbb9e | OK
read_text_file            |                      ~352 | 624e8abbfc4c | OK
search_files              |                      ~374 | b5115581be44 | OK
write_file                |                      ~217 | 46079661b497 | OK

Total: ~4,842 tok (est., cl100k_base) across 18 tools
```

## Public server benchmarks

Measured with `mcpguard audit --format json` across 8 public Node (`npx`) and Python (`uvx`) MCP servers (`sqlite` and `postgres` require database arguments):

| Server | Tools | Est. tokens (`cl100k_base`) |
| --- | ---: | ---: |
| `everything` | 16 | ~11,918 |
| `filesystem` | 18 | ~4,842 |
| `memory` | 9 | ~3,338 |
| `git` | 15 | ~2,440 |
| `time` | 3 | ~971 |
| `sequential-thinking` | 1 | ~606 |
| `puppeteer` | 7 | ~516 |
| `fetch` | 1 | ~309 |

## How `mcpguard` compares

| Tool | Primary strength | Where it wins over `mcpguard` | Where `mcpguard` wins |
| --- | --- | --- | --- |
| **Pipelock** | Runtime egress/DLP proxy for agents | Deeper response scanning & prompt-injection/DLP policies | Tiny 2-dep Go binary, RFC 8785 lockfile + Ed25519 pinning, `--slim` token audit |
| **Snyk Agent Scan** | Static & CI security scanning | Broad vulnerability/rule database across agent configs | Local proxy enforcement (`--allow`, `--sandbox`, `--hash-chain`) + token diet |
| **mcp-slim** | Semantic tool discovery / context savings | Stronger embedding-based tool ranking | Zero ML runtime, instant cold start, combined with cryptographic schema pinning |
| **Docker MCP Gateway** | Containerized MCP server management | Full container isolation & centralized registry/UI | No Docker daemon required; single binary drop-in for local stdio/HTTP servers |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | OK |
| `1` | Schema drift, missing/empty lockfile, invalid signature, broken trace chain, or blocked policy |
| `2` | Configuration or transport error |

## Development

```bash
make vet
make test
make bench
make build
```

## Security guarantees

- Zero cloud egress, telemetry, or relay endpoints.
- Unbuffered SSE and Streamable HTTP streaming with a 10 MiB per-frame/body cap (fails closed).
- Same-origin checks on SSE `event: endpoint` updates and HTTP redirects.
- Fail-closed verification on missing or empty `mcp.lock`, server mismatch, duplicate JSON keys, and duplicate tool names.
- Trace files are opened with mode `0600`. Trace logs, stored `mcp.lock` schemas, and child stderr pass through `internal/redact`.
- Token counts include `~` and `cl100k_base` so estimates are not mistaken for exact model counts.

## License

MIT. Copyright (c) 2026 Shlok Tiwari.
