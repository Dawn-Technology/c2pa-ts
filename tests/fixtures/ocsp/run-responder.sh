#!/usr/bin/env sh
# Starts local OCSP responders for the live tests, using the CA databases created by generate.sh.
# Root-issued leaves: port 2560 (default). Intermediate-issued leaves: port 2561.
# Usage: tests/fixtures/ocsp/run-responder.sh [port]
# Then run: OCSP_LIVE_URL=http://127.0.0.1:2560/ocsp bun test tests/ocsp-live.test.ts
set -eu
cd "$(dirname "$0")"
if [ ! -f work/ca.key ]; then
    ./generate.sh
fi
cd work

state=$(mktemp -d)
loop_pids=""

# openssl exits on a malformed request, so each responder is restarted in a loop.
# Each loop records its current openssl PID so cleanup can stop exactly those processes.
serve() {
    name=$1
    shift
    while true; do
        openssl ocsp "$@" &
        echo $! > "$state/$name.pid"
        wait $! || true
        # Back off so persistent startup failures do not spin.
        sleep 1
    done
}

# Stop the loops first so none restarts openssl, then stop the openssl children they recorded.
cleanup() {
    trap - EXIT
    for pid in $loop_pids; do
        kill "$pid" 2>/dev/null || true
    done
    for f in "$state"/*.pid; do
        [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
    done
    rm -rf "$state"
}

trap cleanup EXIT
trap 'exit 1' INT TERM

serve root -index index.txt -port "${1:-2560}" -CA ca.pem -rsigner ca.pem -rkey ca.key -ndays 1 &
loop_pids="$loop_pids $!"
serve intermediate -index int/index.txt -port 2561 -CA int.pem -rsigner int-ocsp.pem -rkey int-ocsp.key -ndays 1 &
loop_pids="$loop_pids $!"
wait
