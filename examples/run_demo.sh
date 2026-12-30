#!/usr/bin/env bash
# Regenerates examples/report.txt, examples/report.json, examples/report.md and
# examples/report-clean.txt from the bundled synthetic MCP configs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
OUT="${MCP_CONFIG_AUDIT_DEMO_OUT:-$REPO/examples}"

BIN="${MCP_CONFIG_AUDIT_BIN:-}"
if [ -z "$BIN" ]; then
  if [ -x "$REPO/target/x86_64-unknown-linux-musl/release/mcp-config-audit" ]; then
    BIN="$REPO/target/x86_64-unknown-linux-musl/release/mcp-config-audit"
  elif [ -x "$REPO/target/release/mcp-config-audit" ]; then
    BIN="$REPO/target/release/mcp-config-audit"
  else
    BIN="$(command -v mcp-config-audit || true)"
  fi
fi
if [ -z "$BIN" ]; then
  echo "mcp-config-audit binary not found (set MCP_CONFIG_AUDIT_BIN)" >&2
  exit 1
fi

cd "$REPO"
"$BIN" version | grep -q '^mcp-config-audit ' && echo "ok version"

set +e
"$BIN" scan --path examples/vulnerable.mcp.json --path examples/duplicate > "$OUT/report.txt"
rc1=$?
"$BIN" scan --path examples/vulnerable.mcp.json --path examples/duplicate --format json --output "$OUT/report.json" > /dev/null
rc2=$?
"$BIN" scan --path examples/vulnerable.mcp.json --path examples/duplicate --format markdown > "$OUT/report.md"
rc3=$?
"$BIN" scan --path examples/clean.mcp.json > "$OUT/report-clean.txt"
rc4=$?
set -e

[ "$rc1" -eq 1 ] || { echo "report.txt: expected exit 1, got $rc1" >&2; exit 1; }
[ "$rc2" -eq 1 ] || { echo "report.json: expected exit 1, got $rc2" >&2; exit 1; }
[ "$rc3" -eq 1 ] || { echo "report.md: expected exit 1, got $rc3" >&2; exit 1; }
[ "$rc4" -eq 0 ] || { echo "report-clean.txt: expected exit 0, got $rc4" >&2; exit 1; }

grep -q 'MCP001' "$OUT/report.txt" && echo "ok report.txt"
grep -q '"findings": \[' "$OUT/report.json" && echo "ok report.json"
grep -q '# MCP Config Audit Report' "$OUT/report.md" && echo "ok report.md"
grep -q 'No findings.' "$OUT/report-clean.txt" && echo "ok report-clean.txt"
echo "examples regenerated in $OUT"
