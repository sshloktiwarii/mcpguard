#!/usr/bin/env bash
set -euo pipefail

BIN="${MCPGUARD_BIN:-./mcpguard}"
if [[ ! -x "$BIN" ]]; then
  echo "Building mcpguard..." >&2
  go build -o "$BIN" ./cmd/mcpguard
fi

SERVERS=(
  "filesystem|npx -y @modelcontextprotocol/server-filesystem /tmp"
  "memory|npx -y @modelcontextprotocol/server-memory"
  "everything|npx -y @modelcontextprotocol/server-everything"
)

echo "| Server | Tools | Est. Tokens (cl100k_base) |"
echo "| --- | ---: | ---: |"

for entry in "${SERVERS[@]}"; do
  name="${entry%%|*}"
  cmd="${entry#*|}"
  # shellcheck disable=SC2086
  if out="$("$BIN" audit --format json -- $cmd 2>/dev/null)"; then
    tools="$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["toolCount"])')"
    toks="$(printf '%s' "$out" | python3 -c 'import json,sys; print(f"{json.load(sys.stdin)[\"totalEstimatedTokens\"]:,}")')"
    echo "| \`$name\` | $tools | ~$toks |"
  else
    echo "| \`$name\` | error | - |"
  fi
done
