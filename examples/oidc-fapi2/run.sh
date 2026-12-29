#!/bin/sh
# Builds the FAPI 2.0 client and runs it against IdPify over https: a
# pushed signed request, a signed response, DPoP-bound tokens and refusals.
# requires: curl go
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8443}
CLIENT_PORT=${CLIENT_PORT:-3001}
IDP=https://localhost:$IDP_PORT
export IDP_PORT CLIENT_PORT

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


(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
cert=$work/data/tls_cert.pem
until [ -f "$cert" ] && curl -sf --cacert "$cert" "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

go build -o "$work/client" "$here/client/main.go"
"$work/client" -issuer "$IDP" -cacert "$cert" -jwks "127.0.0.1:$CLIENT_PORT"

echo "oidc-fapi2: ok"
