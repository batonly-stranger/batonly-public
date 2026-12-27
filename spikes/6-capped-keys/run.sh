#!/usr/bin/env bash
# Spike 6: OpenRouter per-task capped keys (Mode 2). Stdlib Python, no installs.
#
#   ./run.sh <test>    one of: preflight basic cap stream parallel revoke inflight patch patchlag expiry sweep cleanup
#   ./run.sh all       every test in order, ending with cleanup
#
# Needs an OpenRouter management (provisioning) key in ~/.config/batonly/openrouter-mgmt
# (override with OPENROUTER_MGMT_FILE). The key is read inside Python and never printed.
# Keys minted here are named batonly-spike6-*; their hashes go to .state/ledger.json and only
# those are ever patched or deleted. Logs (keys redacted) go to logs/run-*.jsonl. Both are gitignored.
# The script stops if account spend since the first run passes $1.00. Delete .state/ to reset.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I spike6.py "${1:-all}"
