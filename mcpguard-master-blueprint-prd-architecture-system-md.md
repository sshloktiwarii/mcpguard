# `mcpguard` — Master Product, Architecture & Engineering Blueprint

> **Source:** Idea 6 (*MCP OAuth Debugger, Pinning Guard & Token-Slimming Proxy*)\
> **Portfolio Rank:** #2 of 10 | **Rubric Score:** 121 / 160 (**7.6 / 10**)\
> **Verdict:** Solid Foundation, Needs Optimization\
> **Strategic Role:** Top Developer-Tool Build with Clear Data-Plane Moat & CI/Team Monetization Path

---

## 1. Executive Summary: What, Why & For Whom

### What to Make

**`mcpguard`** is a single, zero-dependency, local-first **Go binary** that wraps any Model Context Protocol (MCP) server over `stdio`, legacy SSE, or Streamable HTTP. It sits transparently on the data plane to:

1. **Audit** startup tool-schema token bloat (`cl100k_base` estimated tokens labeled explicitly as `est.`).
2. **Pin & Verify** every tool's `{name, description, inputSchema}` using RFC 8785 (JCS) canonical JSON + SHA-256 stored in `mcp.lock` to block silent prompt-injection rug-pulls.
3. **Filter** exposed tools via an explicit `--allow` allowlist on `tools/list`.
4. **Scrub** secrets deeply (headers, URL query parameters, JSON body keys, and high-entropy/regex patterns) before any transcript hits stdout or disk.

### Why to Make It

* **Compounding Pain:** MCP builders hit three acute headaches at once: bloated startup schemas (burning 10k–20k tokens before prompt #1), silent upstream tool mutations (supply-chain prompt injection), and leaky/broken auth traces.
* **Structural Moat:** Sitting on the local live data plane makes `mcpguard` sticky. Once `mcp.lock` is committed in Git and enforced in CI, ripping it out degrades security governance.
* **Solo-Builder Fit:** A compiled Go binary needs zero cloud relay, zero database, zero user accounts, low-tens-of-MB RAM, and sub-millisecond framing overhead.

### For Whom

* **Primary User (Free Local CLI):** Solo AI/agent engineers running 3+ MCP servers inside Claude Code, Cursor, or VS Code who want fast visibility into token tax and schema drift.
* **Paid Buyer (Team / Enterprise CI Gate):** Engineering leads and AppSec teams who need deterministic `mcp.lock` pull-request checks (exit code `1` on unapproved tool changes) across internal repositories.

---

## 2. Full 16-Point Scorecard Reference

| \# | Criterion | Score | Justification |
| ---: | --- | ---: | --- |
| 1 | Immediate Time-to-Value | 8 | Prefixing one MCP command immediately reveals tool token costs and schema hash status. |
| 2 | Frictionless Workflow | 7 | Drop-in proxy keeps existing editors intact; wrapping MCP config JSON adds minor friction. |
| 3 | Rock-Solid Reliability | 6 | Rapid MCP transport churn (`stdio`, SSE, Streamable HTTP) can stall live sessions if buffered. |
| 4 | The "Painkiller" Effect | 8 | Hits broken OAuth, context bloat, and unpinned tool rug-pulls simultaneously. |
| 5 | Clean, Modular Architecture | 8 | Clean interceptor chain: transport shim, redactor, tracer, estimator, lockfile, allowlist. |
| 6 | Readable & Maintainable Code | 7 | Go interfaces keep each middleware concise and auditable. |
| 7 | Tooling & Environment Flexibility | 9 | Works across Claude Code, Cursor, VS Code, local stdio, and remote HTTP MCP servers. |
| 8 | Hardware Respect | 9 | Single compiled Go binary in low-tens-of-MB RAM with sub-ms framing overhead. |
| 9 | Observability & Logging | 8 | Decoded JSON-RPC diffs, timings, and error codes once deep redaction is enforced. |
| 10 | Edge-Case Resilience | 5 | Header-only redaction leaks secrets; partial SSE chunks stress naive proxies. |
| 11 | Reproducibility | 8 | Saved redacted JSON-RPC transcripts and lockfile hashes replay deterministically. |
| 12 | Automated Testability | 8 | Mock stdio/HTTP MCP servers and mutated schema fixtures enable fast Go test suites. |
| 13 | The 5-Second Hook | 7 | Narrowing headline to pinning + token-audit + redaction sharpens the pitch immediately. |
| 14 | Aesthetic Trust | 7 | Crisp terminal tables and minimal diffs suit dev buyers when raw JSON stays collapsed. |
| 15 | Low Barrier to Entry | 8 | Single local binary with zero cloud relay, login, or telemetry. |
| 16 | The Shareability Factor | 8 | "This 1 MCP server burns 18,400 tokens on startup" benchmarks travel fast on HN/X. |

**Category Totals:** Value/UX `29/40` · Arch/Flex `33/40` · Ops/QA `29/40` · GTM/Trust `30/40` · **Total `121/160` (`7.6/10`)**

---

## 3. Product Requirements Document (PRD)

### 3.1 Core Positioning & Hook

> **"Stop MCP servers from leaking secrets, mutating tool schemas, and burning 18,000 tokens before your first prompt."**

### 3.2 v1.0 Scope (Strict 4-Day MVP Cut)

* **FR-1 — Transparent Proxy (`mcpguard wrap`):** Supports `-- <cmd> [args...]` (`stdio`) and `--url <http>` (SSE / Streamable HTTP). Unmodified bytes pass straight through unbuffered.
* **FR-2 — Schema Pinning (`mcpguard lock` / `mcpguard verify`):** Extracts `{name, description, inputSchema}` from `tools/list`, canonicalizes via RFC 8785 (JCS), hashes with SHA-256, and writes/verifies `mcp.lock`.
  * `verify` exits `0` on exact match.
  * `verify` exits `1` on any mismatch, printing a unified diff of the mutated fields.
* **FR-3 — Token Audit (`mcpguard audit`):** Prints per-tool and total estimated startup token usage using `cl100k_base`, explicitly labeled with `~` and `(est., cl100k_base)`.
* **FR-4 — Allowlist Gate (`--allow tool1,tool2`):** Filters non-allowlisted items from `tools/list` responses before they reach the client.
* **FR-5 — Deep Structural Secret Scrubber:** Automatically masks sensitive values before any frame hits stdout or `--trace <path>`.

### 3.3 Explicit Non-Goals (Cut from v1.0)

* **No cloud relay, hosted web dashboard, login, or telemetry** (preserves zero-egress trust).
* **No full OAuth DCR / redirect-URI debugger** in v1.0 (defer to v1.1 on top of the exact same read-only tee).
* **No `mcpguard wrap --all` auto-config patcher** in v1.0 (defer to v1.1).
* **No progressive-disclosure meta-tool gateway** (`search_tools` / `call_tool`) in v1.0 (defer to v1.2).
* **No header-only redaction** (banned outright — creates a false sense of security).
* **No claim of "exact token counts"** across Claude/GPT/Gemini tokenizers.

### 3.4 Success Metrics & Acceptance Gates

* **Activation:** Binary install to first `audit` table + `mcp.lock` generation in **< 60 seconds**.
* **Performance:** Added p99 framing latency **< 2 ms**; steady-state RAM **< 30 MB**.
* **Security:** **0** unredacted secrets across 25+ synthetic fixtures (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `?token=`, `client_secret`, `code_verifier`, `access_token`, `refresh_token`, and high-entropy/Gitleaks regex matches).
* **Integrity:** Reordering JSON keys passes `verify` (`exit 0`); a 1-character change to any tool's `description` or `inputSchema` fails closed (`exit 1`).

---

## 4. Key Architectural Decisions (ADRs)

| ADR | Decision | Rejected Alternative | Rationale |
| --- | --- | --- | --- |
| **ADR-01** | **Single compiled Go binary** | Node.js / Python CLI | Zero runtime dependency, \~15–30 MB RAM, instant cold start, effortless cross-OS binary releases. |
| **ADR-02** | **Unbuffered pass-through + read-only tee goroutine** | Full-frame buffering proxy | Legacy SSE and Streamable HTTP heartbeats/cancellations deadlock silently when buffered. |
| **ADR-03** | **RFC 8785 (JCS) canonical JSON + SHA-256** | Raw string hash / pretty-printed JSON | Raw hashes break on harmless key reordering; JCS ensures only semantic/textual mutations trigger drift alerts. |
| **ADR-04** | **Deep structural secret scrubber** | Redacting `Authorization` header only | OAuth secrets routinely appear in URL query params, cookies, and JSON-RPC `params`/`result` bodies. |
| **ADR-05** | **Honest `~est.` token labels (`cl100k_base`)** | Presenting single count as exact | Tokenization varies 10–30% across model families; honesty preserves developer trust. |
| **ADR-06** | **Strict v1 scope cut (`lock`, `verify`, `audit`, `wrap`)** | Shipping OAuth + pinning + slimmer together | Prevents three half-baked tools in a 4-day sprint; OAuth debugger layers cleanly in v1.1. |

---

## 5. System Architecture & Data Flow

```text
[Client: Claude Code / Cursor / VS Code]
                 │
                 ▼  (stdio JSON-RPC  OR  SSE / Streamable HTTP)
┌──────────────────────────────────────────────────────────────────────┐
│                      mcpguard (Single Go Binary)                     │
│                                                                      │
│  1. Transport Shim (internal/transport)                              │
│     • Raw unbuffered byte pass-through (preserves SSE heartbeats)    │
│     • Copies frames asynchronously into a read-only tee goroutine    │
│                                                                      │
│  2. Policy Gate (on `tools/list` response only)                      │
│     • RFC 8785 JCS Canonicalizer + SHA-256 (internal/lock)           │
│     • Compares hashes against `mcp.lock` (fail-closed on drift)      │
│     • Drops tools absent from `--allow` flag                         │
│                                                                      │
│  3. Read-Only Tee Goroutine                                          │
│     ├─► Deep Secret Scrubber (internal/redact)                       │
│     │     headers + ?query= + JSON body keys + regex/entropy         │
│     ├─► Token Estimator (internal/tokens)                            │
│     │     per-tool ~tok (cl100k_base est.)                           │
│     └─► Local JSONL Trace (only when `--trace <path>` is passed)     │
└──────────────────────────────────────────────────────────────────────┘
                 │
                 ▼  (unmodified bytes if allowed)
       [Upstream Local stdio / Remote HTTP MCP Server]
```

### Repository Layout

```text
mcpguard/
├── cmd/mcpguard/
│   ├── main.go          # CLI router (wrap, lock, verify, audit)
│   └── exitcodes.go     # 0=OK, 1=Drift/Blocked, 2=Config/Transport Error
├── internal/
│   ├── transport/       # stdio & HTTP/SSE unbuffered shims + tee reader
│   ├── redact/          # header, query, JSON-key, regex/entropy scrubber
│   ├── lock/            # RFC 8785 canonicalizer, SHA-256 hasher, lockfile I/O & diff
│   ├── tokens/          # cl100k_base estimator + terminal table formatter
│   └── filter/          # `--allow` allowlist filter for `tools/list`
├── testdata/
│   ├── secrets/         # 25+ synthetic auth/cookie/query/body leak fixtures
│   └── schemas/         # key-reordered vs 1-word prompt-injection fixtures
├── go.mod
├── go.sum
└── SYSTEM.md            # Engineering & AI-agent operating contract
```

---

## 6. `SYSTEM.md` (Engineering & AI-Agent Operating Contract)

> Drop this section directly into the repository root as `SYSTEM.md`.

```markdown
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
```

---

## 7. CLI & UX Design Specification

* **`mcpguard audit -- <cmd>`** — Prints compact right-aligned table: `TOOL | EST. TOKENS (cl100k_base) | SHA-256 (short) | STATUS`. Footer: `Total: ~18,400 tok (est.) across 26 tools`.
* **`mcpguard lock -- <cmd>`** — Writes canonical `mcp.lock` and outputs summary (`+3 added, 0 modified, 0 removed`).
* **`mcpguard verify -- <cmd>`** — CI entrypoint. Exits `0` on exact match; exits `1` on mismatch with unified diff of changed `{name, description, inputSchema}`.
* **`mcpguard wrap --allow read_file,search -- <cmd>`** — Transparent proxy; drops unlisted tools from `tools/list`. Logs redacted JSONL only if `--trace <path>` is explicitly passed.

---

## 8. 4-Day Solo Execution Roadmap & Launch Plan

| Day | Deliverable | Verification Gate |
| ---: | --- | --- |
| **Day 1** | Go module scaffold + unbuffered `stdio` & HTTP/SSE transport shim + tee goroutine | Mock stdio & SSE servers stream heartbeats with zero stalls |
| **Day 2** | `internal/redact` deep scrubber (headers, URL params, JSON keys, regex/entropy) | 25+ synthetic leak fixtures produce **0** raw secret bytes |
| **Day 3** | `internal/lock` (RFC 8785 + SHA-256), `lock`/`verify`, and `--allow` filter | Reordered keys pass (`exit 0`); 1-word edit fails closed (`exit 1`) |
| **Day 4** | `internal/tokens` (`audit` table), `--trace` output, static binary release & README | Fresh-machine install to first audit + `mcp.lock` in **< 60s** |

### Day 5 Launch & Distribution Playbook

Run `mcpguard audit` against the top 10 most popular public MCP servers and publish a single crisp benchmark table:

> *"We measured the startup token tax of 10 popular MCP servers (worst offender: \~18,400 est. tokens before prompt #1)."*

Post directly to Hacker News, X, and MCP developer communities with zero fluff and a link to the single static binary.