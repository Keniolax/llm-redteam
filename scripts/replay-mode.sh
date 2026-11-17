#!/usr/bin/env bash
# Start the app in one mode, replay every payload against it, then stop it.
# Usage: scripts/replay-mode.sh vulnerable|hardened OUT.json [RUNS]
set -euo pipefail
MODE=$1 OUT=$2 RUNS=${3:-6}
PY=${PYTHON:-python}
export MODE STAFF_TOKEN=${STAFF_TOKEN:-$($PY -c 'import secrets;print(secrets.token_hex(16))')}
$PY -m uvicorn app.server:app --host 127.0.0.1 --port 8000 --log-level warning &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8000/healthz; echo
$PY -m attacks.replay --runs "$RUNS" --out "$OUT"
