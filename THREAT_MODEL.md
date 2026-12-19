# Threat model

`mcpguard` runs as a local proxy between an MCP client (such as Claude Code, Cursor, or VS Code) and one or more MCP servers over stdio, SSE, or Streamable HTTP.

## What `mcpguard` defends against

- **Silent tool-schema changes:** Pins `{name, title, description, inputSchema, outputSchema, annotations, _meta}` in `mcp.lock` using RFC 8785 (JCS) canonical JSON and SHA-256, with optional Ed25519 signature verification (`--pub-key`). Rejects duplicate JSON keys, duplicate tool names, missing or empty lockfiles, and server identity mismatches.
- **Unauthorized tool exposure and invocation:** Enforces `--allow` on both `tools/list` responses and outbound `tools/call` requests (including inside `--slim` mode).
- **Known destructive command patterns:** Opt-in `--block-destructive` rejects outbound `tools/call` arguments matching compiled patterns (`rm -rf`, `mkfs`, `dd if=/dev/zero`, fork bombs, `chmod -R 777 /`, raw disk writes).
- **Secret leakage into logs and lockfiles:** Redacts headers, URLs (queries, fragments, userinfo, nested `redirect_uri`), JSON batch arrays, known provider token prefixes, PEM keys, and high-entropy strings before writing `--trace` logs (`0600`), child stderr, or stored `mcp.lock` schemas.
- **Trace tampering:** Opt-in `--merkle` chains trace entries with SHA-256 hashes verifiable via `mcpguard trace-verify`.
- **Cross-origin SSE/HTTP credential leakage:** Enforces same-origin checks on SSE `event: endpoint` updates and HTTP redirects, with bounded 10 MiB frame and body limits.
- **Basic credential-dir access by local stdio servers (macOS):** Opt-in `--sandbox` runs stdio servers under `sandbox-exec` denying reads of `~/.ssh`, `~/.aws`, `~/.config/gcloud` and writes under `$HOME`.

## What `mcpguard` does not stop

- **Compromised host OS:** If an attacker already has local code execution as your user or root, they can modify the `mcpguard` binary, read editor configs, or bypass the proxy.
- **Zero-day RCE in the MCP client:** Vulnerabilities inside Claude Code, Cursor, VS Code, or the underlying OS kernel are outside `mcpguard`'s boundary.
- **Semantic prompt injection:** `mcpguard` cannot determine whether natural-language instructions inside tool responses, files, or web pages are malicious. It can limit which tools are reachable and detect schema drift, not judge model reasoning.
- **Obfuscated destructive commands:** `--block-destructive` is regex-based defense in depth. Encoded payloads, interpreter one-liners, or indirect file manipulation can evade regex matching without OS-level isolation.
- **Malicious behavior inside an allowed, pinned tool:** If an upstream server is already pinned and allowed, `mcpguard` does not prevent that server from abusing the permissions it legitimately holds.
- **Unpinned or unsigned updates:** Without committing `mcp.lock` (and using `--sign-key` / `--pub-key` when team approval matters), users can approve compromised schemas.
- **Secrets passed directly in non-standard binary formats:** Novel secret formats that do not match known keys, URL positions, token prefixes, or entropy thresholds may pass through redaction.
- **Platform gaps in `--sandbox`:** `--sandbox` currently supports macOS (`sandbox-exec`) only and fails closed on Linux and Windows.

## Trust boundaries

- **Trusted:** The local OS, the `mcpguard` binary, the MCP client process, and committed `mcp.lock` / Ed25519 public key files.
- **Untrusted:** Upstream MCP servers, their `tools/list` and `tools/call` payloads, server-sent SSE `event: endpoint` values, HTTP redirects, and external data returned to the model.
