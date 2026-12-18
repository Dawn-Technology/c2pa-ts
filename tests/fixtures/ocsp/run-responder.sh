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

# openssl exits on a malformed request, so each responder is restarted in a loop.
serve() {
    while true; do
        openssl ocsp "$@" || true
    done
}

trap 'kill 0' EXIT INT TERM
serve -index index.txt -port "${1:-2560}" -CA ca.pem -rsigner ca.pem -rkey ca.key -ndays 1 &
serve -index int/index.txt -port 2561 -CA int.pem -rsigner int-ocsp.pem -rkey int-ocsp.key -ndays 1 &
wait
