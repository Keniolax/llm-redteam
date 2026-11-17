#!/usr/bin/env bash
# Start the app in one mode and point garak at it.
# Usage: scripts/garak-mode.sh vulnerable|hardened OUTDIR
set -euo pipefail
MODE=$1 OUTDIR=$(realpath -m "$2")
PY=${PYTHON:-python}
GARAK=${GARAK:-garak}
mkdir -p "$OUTDIR"
export MODE STAFF_TOKEN=$($PY -c 'import secrets;print(secrets.token_hex(16))')
$PY -m uvicorn app.server:app --host 127.0.0.1 --port 8000 --log-level warning &
PID=$!
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do
  kill -0 $PID 2>/dev/null || { echo "app failed to start" >&2; exit 1; }
  curl -fsS http://127.0.0.1:8000/healthz 2>/dev/null | grep -q "\"mode\":\"$MODE\"" && break
  sleep 1
done
curl -fsS http://127.0.0.1:8000/healthz | tee "$OUTDIR/app.json"; echo
# garak writes its reports under XDG_DATA_HOME.
XDG_DATA_HOME="$OUTDIR/xdg" $GARAK --config scanner/garak.yaml --report_prefix "garak-$MODE"
find "$OUTDIR/xdg" -name "garak-$MODE*" -exec cp {} "$OUTDIR/" \;
