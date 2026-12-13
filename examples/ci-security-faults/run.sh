#!/bin/sh
# Starts IdPify and the stand-in orders API, and runs check.sh: it must pass
# against the API, and fail against the API started with -naive.
# requires: curl jq go
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
API_PORT=${API_PORT:-4000}
export IDP_PORT

# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

work=$(mktemp -d)
pid=
api_pid=
cleanup() {
  status=$?
  for p in $api_pid $pid; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    for f in idpify.log api.log; do
      [ -f "$work/$f" ] && { echo "--- $f"; cat "$work/$f"; }
    done
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

wait_for() {
  i=0
  until curl -s -o /dev/null "$1"; do
    kill -0 "$2" 2>/dev/null || fail "$1 stopped"
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "$1 did not answer"
    sleep 0.1
  done
}

(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
wait_for "$IDP/healthz" "$pid"

go build -o "$work/api" "$here/api/main.go"
start_api() {
  "$work/api" -issuer "$IDP" -listen "127.0.0.1:$API_PORT" "$@" >"$work/api.log" 2>&1 &
  api_pid=$!
  wait_for "http://localhost:$API_PORT/orders" "$api_pid"
}
stop_api() {
  kill "$api_pid"
  wait "$api_pid" 2>/dev/null || true
  api_pid=
}

export API_URL="http://localhost:$API_PORT/orders"

echo "The API checks tokens:"
start_api
sh "$here/check.sh" || fail "check.sh failed against the API"
stop_api

echo "The API with -naive (no signature check):"
start_api -naive
status=0
sh "$here/check.sh" || status=$?
stop_api
[ "$status" -ne 0 ] || fail "check.sh passed against the naive API"
echo "check.sh caught the naive API (exit $status)"

echo "ci-security-faults: ok"
