#!/usr/bin/env bash
set -euo pipefail

BIN="${MCPGUARD_BIN:-./mcpguard}"
if [[ ! -x "$BIN" ]]; then
  echo "Building mcpguard..." >&2
  go build -o "$BIN" ./cmd/mcpguard
fi

# Note: servers requiring API tokens are skipped cleanly if unset.
SERVERS=(
  "filesystem|npx -y @modelcontextprotocol/server-filesystem /tmp"
  "memory|npx -y @modelcontextprotocol/server-memory"
  "everything|npx -y @modelcontextprotocol/server-everything"
  "sequential-thinking|npx -y @modelcontextprotocol/server-sequential-thinking"
  "fetch|uvx mcp-server-fetch"
  "time|uvx mcp-server-time"
  "git|uvx mcp-server-git"
  "sqlite|uvx mcp-server-sqlite"
  "puppeteer|npx -y @modelcontextprotocol/server-puppeteer"
  "postgres|npx -y @modelcontextprotocol/server-postgres"
)

echo "| Server | Tools | Est. Tokens (cl100k_base) |"
echo "| --- | ---: | ---: |"

for entry in "${SERVERS[@]}"; do
  name="${entry%%|*}"
  cmd="${entry#*|}"
  # shellcheck disable=SC2086
  if out="$("$BIN" audit --format json -- $cmd 2>/dev/null)"; then
    row="$(printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(str(d["toolCount"]) + "|" + format(d["totalEstimatedTokens"], ","))')"
    tools="${row%%|*}"
    toks="${row#*|}"
    echo "| \`$name\` | $tools | ~$toks |"
  else
    echo "| \`$name\` | skipped/error | - |"
  fi
done
