#!/bin/sh
# Runs with-idpify.sh twice: with tests.sh, which must pass, and with a
# test that fails, whose status and IdPify's log must come through.
# requires: curl jq
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

out=$(mktemp)
trap 'rm -f "$out"' EXIT

sh "$here/with-idpify.sh" sh "$here/tests.sh"

status=0
sh "$here/with-idpify.sh" sh -c 'echo "a test that fails"; exit 3' >"$out" 2>&1 || status=$?
cat "$out"
if [ "$status" -ne 3 ]; then
  echo "FAIL: a failing test gave status $status, want 3" >&2
  exit 1
fi
if ! grep -q -- '--- IdPify log' "$out"; then
  echo "FAIL: no IdPify log after a failing test" >&2
  exit 1
fi

echo "ci-shell: ok"
