#!/bin/sh
# Makes a client key with openssl, starts IdPify with config.json, runs
# app.py against it and stops it.
# requires: curl python3 openssl
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
export IDP_PORT

# Test values for the configuration's ${NAME} settings.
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

# The app's signing key, as Apple's developer account hands out a P-256
# key (.p8). IdPify gets its public half as the client's JWK.
APPLE_KEY_FILE=$work/client-key.pem
openssl ecparam -name prime256v1 -genkey -noout -out "$APPLE_KEY_FILE"
eval "$(python3 -I "$here/app.py" jwk "$APPLE_KEY_FILE")"
export APPLE_KEY_FILE APPLE_KEY_X APPLE_KEY_Y

(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

python3 -I "$here/app.py"
