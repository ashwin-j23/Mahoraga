#!/usr/bin/env bash
# Start BOTH dashboards on THIS machine, reading the same live data:
#   - Mahoraga: the antivirus/EDR control dashboard (Grafana-style)
#   - Tempest : the Host Defence monitor, which reads Mahoraga's export feed
# The Mahoraga service writes the feed; Tempest reads it. Press Ctrl-C to stop everything.
#
#   run it from your own shell:   bash mahoraga-lab/both-dashboards.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
MAHORAGA="$HERE/../mahoraga"
TEMPEST="${TEMPEST:-/home/aj/Documents/project/Tempest}"
PY="/tmp/claude-1000/s/366246401697/scratchpad/venv/bin/python"   # Mahoraga needs its deps
PY3="$(command -v python3)"                                       # Tempest web view is stdlib-only
MPORT="${MPORT:-8787}"
TPORT="${TPORT:-8799}"
DEMO="$HERE/dash-demo"

if [ ! -x "$PY" ]; then
  echo "The venv with Mahoraga's deps isn't there anymore."
  echo "Recreate it:  python3 -m venv ~/mahoraga-venv && ~/mahoraga-venv/bin/pip install -r $MAHORAGA/requirements.txt"
  echo "then set  PY=~/mahoraga-venv/bin/python  at the top of this script."
  exit 1
fi

mkdir -p "$DEMO/state" "$DEMO/log" "$DEMO/run" "$DEMO/watch"
cat > "$DEMO/config.yaml" <<YAML
mode: auto
state_dir: $DEMO/state
log_dir: $DEMO/log
run_dir: $DEMO/run
bad_hashes: $DEMO/bad_hashes.txt
alerts: {dedupe_seconds: 5}
files: {watch: [$DEMO/watch]}
ai: {enabled: false}
login: {enabled: false}
intel: {enabled: false}
web: {enabled: false}
netwatch: {enabled: false}
spy: {enabled: false}
devices: {enabled: false}
integrity: {enabled: false}
posture: {enabled: false}
supply_chain: {enabled: false}
scheduled_scan: {enabled: false}
response: {isolate_on: []}
YAML

echo "Starting the Mahoraga service (writes the feed Tempest reads) ..."
"$PY" "$MAHORAGA/mahoraga.py" --config "$DEMO/config.yaml" run > "$DEMO/service.log" 2>&1 &
SVC=$!
echo "Starting the Mahoraga dashboard on :$MPORT ..."
"$PY" "$MAHORAGA/dashboard.py" --config "$DEMO/config.yaml" --port "$MPORT" --token mahoraga-demo > "$DEMO/dashboard.log" 2>&1 &
MDASH=$!
echo "Starting the Tempest monitor on :$TPORT ..."
"$PY3" "$HERE/tempest-monitor-web.py" --tempest "$TEMPEST" \
    --export "$DEMO/state/export/mahoraga-export.json" --port "$TPORT" > "$DEMO/tempest.log" 2>&1 &
TDASH=$!

cleanup() { echo; echo "stopping..."; kill "$SVC" "$MDASH" "$TDASH" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT INT TERM
sleep 3

cat <<MSG

=== Both dashboards are live (localhost only) ===

  Mahoraga - antivirus control (Grafana-style), the ?t=... token is required:
    http://127.0.0.1:$MPORT/?t=mahoraga-demo

  Tempest - Host Defence monitor, reading Mahoraga's feed:
    http://127.0.0.1:$TPORT/

Drop a test file into the watched folder to watch BOTH react:
  printf '%s' 'X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*' > $DEMO/watch/eicar.com

Press Ctrl-C to stop everything.
MSG

wait
