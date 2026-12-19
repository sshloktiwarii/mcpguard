# mcpguard

Single-binary, zero-egress Go proxy that sits on the Model Context Protocol (MCP) data plane to:

- **Audit** startup tool-schema token bloat (`~est., cl100k_base`) with short SHA-256 and lock status.
- **Pin & Verify** every tool (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`) using RFC 8785 (JCS) canonical JSON + SHA-256 in `mcp.lock`.
- **Gate** exposed tools with `--allow` on both `tools/list` responses and outbound `tools/call` requests.
- **Scrub** secrets deeply (headers, URLs/fragments/userinfo/nested params, JSON batch arrays, known token formats, PEM keys, and Shannon entropy) before writing `--trace` logs (`0600`) or forwarding child stderr.

## Install / Build

```bash
go build -o mcpguard ./cmd/mcpguard
```

## Quickstart

```bash
# Audit startup token cost (with optional lockfile status and JSON/SARIF output)
mcpguard audit --lock-file mcp.lock -- python -m my_mcp_server
mcpguard audit --format json --lock-file mcp.lock -- python -m my_mcp_server

# Pin tool schemas atomically to mcp.lock (supports nextCursor pagination)
mcpguard lock -- python -m my_mcp_server
mcpguard lock --update read_file -- python -m my_mcp_server

# CI drift gate (fails closed on missing/empty lockfile or any mutation)
mcpguard verify --format sarif --header "Authorization: Bearer $TOKEN" --url https://api.example.com/mcp

# Transparent 2-way proxy (stdio or SSE/Streamable HTTP)
mcpguard wrap --allow read_file,search --lock-file mcp.lock --trace trace.jsonl -- python -m my_mcp_server
```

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
