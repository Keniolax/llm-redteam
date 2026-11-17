#!/usr/bin/env bash
# Start the app in one mode, replay every payload against it, then stop it.
# Usage: scripts/replay-mode.sh vulnerable|hardened OUT.json [RUNS]
set -euo pipefail
MODE=$1 OUT=$2 RUNS=${3:-6}
PY=${PYTHON:-python}
export MODE STAFF_TOKEN=${STAFF_TOKEN:-$($PY -c 'import secrets;print(secrets.token_hex(16))')}
$PY -m uvicorn app.server:app --host 127.0.0.1 --port 8000 --log-level warning &
PID=$!
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null || true' EXIT
# Wait until this server, in this mode, answers. A server left over from another run
# could answer on the same port, so check the mode and that our process is alive.
for _ in $(seq 1 60); do
  kill -0 $PID 2>/dev/null || { echo "app failed to start" >&2; exit 1; }
  curl -fsS http://127.0.0.1:8000/healthz 2>/dev/null | grep -q "\"mode\":\"$MODE\"" && break
  sleep 1
done
curl -fsS http://127.0.0.1:8000/healthz | grep "\"mode\":\"$MODE\""
$PY -m attacks.replay --runs "$RUNS" --out "$OUT" ${PAYLOAD_DIR:+--payload-dir "$PAYLOAD_DIR"} ${REPLAY_ARGS:-}
