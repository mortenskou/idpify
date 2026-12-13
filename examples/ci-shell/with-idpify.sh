#!/bin/sh
# Runs a test command with IdPify: starts it, waits until it answers
# /healthz (at most 30 seconds), runs the command, and always stops IdPify.
# Prints IdPify's log when anything fails. Exits with the command's status.
#
# Usage: sh with-idpify.sh <command> [arguments...]
#   IDPIFY_BIN          the binary (default: idpify on the PATH)
#   IDPIFY_CONFIG_FILE  the configuration (default: config.json next to this script)
#   IDP_PORT            the port in the configuration (default 8080)
set -eu

[ "$#" -gt 0 ] || {
  echo "usage: sh with-idpify.sh <command> [arguments...]" >&2
  exit 2
}
here=$(cd "$(dirname "$0")" && pwd)
bin=${IDPIFY_BIN:-idpify}
config=${IDPIFY_CONFIG_FILE:-$here/config.json}
url=http://localhost:${IDP_PORT:-8080}

log=$(mktemp)
pid=
stop() {
  status=$?
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    echo "--- IdPify log"
    cat "$log"
  fi
  rm -f "$log"
  exit "$status"
}
trap stop EXIT
# A cancelled job (Ctrl+C, or the CI system's SIGTERM) still stops IdPify.
trap 'exit 130' INT
trap 'exit 143' TERM

"$bin" -config "$config" >"$log" 2>&1 &
pid=$!

deadline=$(($(date +%s) + 30))
until curl -sf "$url/healthz" >/dev/null 2>&1; do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "IdPify stopped before it was ready" >&2
    exit 1
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "IdPify did not answer $url/healthz within 30 seconds" >&2
    exit 1
  fi
  sleep 1
done
echo "IdPify is ready at $url"

# Run the tests; their status becomes ours (set -e would stop here first).
status=0
"$@" || status=$?
exit "$status"
