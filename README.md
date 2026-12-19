# mcpguard

Single-binary, zero-egress Go proxy that sits on the Model Context Protocol (MCP) data plane to:

- **Audit** startup tool-schema token bloat (`~est., cl100k_base`) with short SHA-256 and lock status.
- **Pin & Verify** every tool (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`) using RFC 8785 (JCS) canonical JSON + SHA-256 in `mcp.lock`.
- **Gate** exposed tools with `--allow` on both `tools/list` responses and outbound `tools/call` requests.
- **Scrub** secrets deeply (headers, URLs/fragments/userinfo/nested params, JSON batch arrays, known token formats, PEM keys, and Shannon entropy) before writing `--trace` logs (`0600`) or forwarding child stderr.

## Install / Build

Download static release binaries (macOS, Linux, Windows, `amd64`/`arm64`) from [GitHub Releases](https://github.com/sshloktiwarii/mcpguard/releases), or build from source:

```bash
go build -o mcpguard ./cmd/mcpguard
```

## Quickstart

```bash
# Audit startup token cost (always exits 0; use verify to gate CI)
mcpguard audit --lock-file mcp.lock -- python -m my_mcp_server
mcpguard audit --format json --lock-file mcp.lock -- python -m my_mcp_server

# Pin tool schemas atomically to mcp.lock (supports nextCursor pagination)
mcpguard lock -- python -m my_mcp_server
mcpguard lock --update read_file -- python -m my_mcp_server

# CI drift gate (fails closed on missing/empty lockfile or any mutation)
mcpguard verify --format sarif --header "Authorization: Bearer $TOKEN" --url https://api.example.com/mcp

# Auto-wrap Claude Desktop, Cursor, or VS Code MCP configs (with .mcpguard.bak backup)
mcpguard init --dry-run
mcpguard init --lock
mcpguard init --bin /usr/local/bin/mcpguard --config ~/.cursor/mcp.json
mcpguard init --undo

# Generate Ed25519 keys, sign mcp.lock, and verify signature
mcpguard keygen --out mcpguard
mcpguard lock --sign-key mcpguard.key -- python -m my_mcp_server
mcpguard verify --pub-key mcpguard.pub -- python -m my_mcp_server

# Transparent 2-way proxy (with optional --slim, --sandbox, --merkle, --block-destructive)
mcpguard wrap --slim --allow read_file --trace trace.jsonl --merkle --block-destructive -- python -m my_mcp_server
mcpguard wrap --sandbox -- npx -y @modelcontextprotocol/server-filesystem /tmp
mcpguard trace-verify --trace trace.jsonl
```

## Real Output

`mcpguard audit -- npx -y @modelcontextprotocol/server-filesystem /tmp`:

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

### Live Public MCP Server Benchmark (`./scripts/bench_servers.sh`)

Measured across 8 live Node (`npx`) and Python (`uvx`) MCP servers (`sqlite` and `postgres` require DB args/URLs):

| Server | Tools | Est. Tokens (cl100k_base) |
| --- | ---: | ---: |
| `everything` | 16 | ~11,918 |
| `filesystem` | 18 | ~4,842 |
| `memory` | 9 | ~3,338 |
| `git` | 15 | ~2,440 |
| `time` | 3 | ~971 |
| `sequential-thinking` | 1 | ~606 |
| `puppeteer` | 7 | ~516 |
| `fetch` | 1 | ~309 |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | OK |
| `1` | Schema drift, missing/empty lockfile, or blocked policy |
| `2` | Configuration or transport error |

## Development

```bash
make vet
make test
make bench
make build
```

## Security Invariants

1. Zero cloud egress, telemetry, or relay endpoints.
2. Unbuffered SSE/Streamable HTTP streaming with bounded frame/body limits (10 MiB, fail closed).
3. Fail-closed verification on missing/empty `mcp.lock`, duplicate JSON keys, and duplicate tool names.
4. Trace files opened with mode `0600`; all trace and child stderr bytes pass through `internal/redact`.
5. Honest token labeling (`~` and `cl100k_base` est.) on every row and total.

## License

MIT — © 2026 Shlok Tiwari
