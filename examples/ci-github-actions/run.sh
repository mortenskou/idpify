#!/bin/sh
# The steps of the workflow's service job on your machine: IdPify with its
# configuration in IDPIFY_CONFIG, polled until ready, then tests.sh.
# requires: curl jq
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
export IDP_PORT

# Test values for the configuration's ${NAME} settings; in the workflow
# they are repository secrets.
set -a
. "$here/example.env"
set +a

work=$(mktemp -d)
pid=
cleanup() {
  status=$?
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ] && [ -f "$work/idpify.log" ]; then
    echo "--- IdPify log"
    cat "$work/idpify.log"
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# The whole configuration in one variable, as the service container gets it.
IDPIFY_CONFIG=$(cat "$here/config.json")
export IDPIFY_CONFIG
(cd "$work" && exec "$IDPIFY_BIN") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done
grep -q 'config=IDPIFY_CONFIG' "$work/idpify.log" || fail "IdPify did not read IDPIFY_CONFIG"

sh "$here/tests.sh"

echo "ci-github-actions: ok"
