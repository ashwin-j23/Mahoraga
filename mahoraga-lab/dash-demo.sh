#!/usr/bin/env bash
# Launch the Mahoraga control dashboard with live data on THIS dev machine (no install, no root).
# It starts the Mahoraga service + the dashboard against a writable demo config, using the venv
# that has Mahoraga's dependencies. Open the URL it prints. Press Ctrl-C to stop both.
#
#   run it from your own shell:   bash mahoraga-lab/dash-demo.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
MAHORAGA="$HERE/../mahoraga"
PY="/tmp/claude-1000/s/366246401697/scratchpad/venv/bin/python"
PORT="${PORT:-8787}"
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

echo "Starting the Mahoraga service (demo, watching $DEMO/watch) ..."
"$PY" "$MAHORAGA/mahoraga.py" --config "$DEMO/config.yaml" run > "$DEMO/service.log" 2>&1 &
SVC=$!
cleanup() { echo; echo "stopping..."; kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; }
trap cleanup EXIT INT TERM
sleep 3

echo "Tip: in ANOTHER terminal, drop a test file into the watched folder to see it react:"
echo "     printf '%s' 'X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*' > $DEMO/watch/eicar.com"
echo
echo ">>> OPEN THIS EXACT URL IN YOUR BROWSER (the ?t=... token is required):"
echo ">>> http://127.0.0.1:$PORT/?t=mahoraga-demo"
echo
# Fixed token for the demo so the URL never changes (localhost only). Real installs get a random one.
"$PY" "$MAHORAGA/dashboard.py" --config "$DEMO/config.yaml" --port "$PORT" --token mahoraga-demo
