#!/bin/sh
# Starts IdPify with the Okta profile on https (a self-signed certificate),
# installs @okta/jwt-verifier in this folder and runs verify.mjs, which
# exits with an error when a check fails. CI only checks that it parses.
# requires: curl node npm
# ci: syntax
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP_URL=https://localhost:$IDP_PORT
export IDP_PORT IDP_URL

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

# tls.self_signed writes the certificate to the data directory.
IDP_DATA_DIR=$work/data
export IDP_DATA_DIR
(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until [ -f "$IDP_DATA_DIR/tls_cert.pem" ] && curl -sf --cacert "$IDP_DATA_DIR/tls_cert.pem" "$IDP_URL/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

cd "$here"
npm ci
NODE_EXTRA_CA_CERTS=$IDP_DATA_DIR/tls_cert.pem node verify.mjs

echo "emulate-okta-jwt-verifier-node: ok"
