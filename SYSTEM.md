# SYSTEM.md — mcpguard Engineering Contract

## 1. Mission
Build and maintain a fast, deterministic, zero-egress Go proxy that audits MCP startup token tax, pins tool schemas against silent rug-pulls, enforces explicit tool allowlists, and deeply scrubs secrets from all logged traces.

## 2. Hard Invariants (Never Violate)
1. **Zero Cloud Egress:** Never add telemetry, analytics, update-check pings, or remote relay endpoints.
2. **Unbuffered Streaming:** Never buffer SSE or Streamable HTTP response streams on the hot path. All inspection runs on a read-only tee goroutine except `tools/list` policy gating.
3. **Fail Closed on Drift:** When `mcp.lock` exists and a tool's JCS SHA-256 hash does not match, `verify` MUST exit `1` and `wrap` MUST block the mutated tool.
4. **No Raw Secret Output:** Every byte written to stdout trace logs or `--trace` files MUST pass through `internal/redact`. Header-only redaction is prohibited.
5. **Honest Token Labeling:** Every token number displayed to users MUST include `~` and the tokenizer name (`cl100k_base est.`).

## 3. Coding Conventions
- Keep packages strictly decoupled: `internal/redact`, `internal/lock`, `internal/tokens`, and `internal/filter` MUST remain pure and independently unit-testable with zero network calls.
- Prefer Go standard library packages; justify every external dependency in `go.mod`.
- Return explicit, actionable CLI errors containing the exact remediation command (e.g., `mcpguard lock --update <tool>`).

## 4. Required Test Gates Before Merge
- `go test ./...` passes with `-race` enabled.
- Redaction fixture suite (`testdata/secrets/`) produces **0** leaked tokens/secrets.
- Lockfile suite (`testdata/schemas/`) proves key reordering passes and 1-char edits fail closed.