# Contributing to mcpguard

`mcpguard` stays intentionally small: a single Go binary with **2 direct dependencies** (`github.com/sergi/go-diff` and `github.com/tiktoken-go/tokenizer`).

Please do not propose new runtime dependencies (LLM classifiers, embedding models, SQLite, etc.) without opening an issue first.

## Local Development

```bash
go vet ./...
go test -race -timeout 30s ./...
go build -o mcpguard ./cmd/mcpguard
```

## Pull Requests

- Keep changes small and focused on one bug or feature.
- Add unit tests for new parsing, locking, redaction, or transport logic.
- Run `go vet ./...` and `go test -race ./...` before opening a PR.
- Update [THREAT_MODEL.md](THREAT_MODEL.md) if your change alters a security boundary.
