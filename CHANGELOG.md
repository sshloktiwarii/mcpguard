# Changelog

All notable changes to `mcpguard` are documented in this file.

## [Unreleased]

## [1.1.2] - 2026-12-20

### Changed
- Added CI and Release status badges to `README.md`, documented `--redact-io`, `--warn-destructive`, and Linux bubblewrap (`bwrap`) alongside macOS Seatbelt (`sandbox-exec`) with explicit note that network egress is not restricted by default.
- Updated `--sandbox` flag help text in `cmd/mcpguard/wrap.go` to mention both macOS Seatbelt (`sandbox-exec`) and Linux bubblewrap (`bwrap`).
- Noted `docs/demo.gif` location in `README.md` for an optional terminal demo GIF.
- Confirmed `govulncheck ./...` is enabled in `.github/workflows/ci.yml`.

## [1.1.1] - 2026-12-20

### Changed
- Renamed `internal/ledger/merkle.go` to `internal/ledger/chain.go` and replaced "Merkle tree" terminology with "sequential SHA-256 hash chain".
- Added `--hash-chain` flag on `wrap`; `--merkle` remains as a deprecated alias with a stderr warning.
- Tightened macOS Seatbelt profile (`--sandbox`) to also deny reads of `~/.kube`, `~/.gnupg`, and `~/.env`, and updated `sandbox.go` and `THREAT_MODEL.md` to accurately document the allow-default boundary.
- Updated `README.md` to remove `--block-destructive` from the headline example.

### Added
- `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

## [1.1.0] - 2026-12-20

### Added
- Ed25519 lockfile signing (`keygen`, `--sign-key`, `--pub-key`).
- `--slim` mode replacing `tools/list` with `search_tools` and `call_tool`.
- macOS Seatbelt `--sandbox` wrapper for stdio MCP servers.
- Same-origin SSE/HTTP checks and OAuth 401 test coverage.
- 8-server startup token benchmark and `THREAT_MODEL.md`.
