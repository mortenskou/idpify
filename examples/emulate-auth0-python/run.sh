#!/bin/sh
# Starts IdPify with the Auth0 profile over https (a self-signed certificate
# in a temporary data directory), installs the pinned auth0-python in a
# virtual environment and runs app.py: tokens, verification, userinfo,
# revocation, and the fault tokens refused. CI only parses app.py.
# requires: curl python3
# ci: syntax
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=https://localhost:$IDP_PORT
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

# IdPify makes its certificate for the issuer's host on the first start and
# keeps it in data_dir (./data, here in the temporary folder).
(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
cert=$work/data/tls_cert.pem
i=0
until [ -f "$cert" ] && curl -sf --cacert "$cert" "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

python3 -m venv "$work/venv"
"$work/venv/bin/pip" install --quiet --require-hashes -r "$here/requirements.txt"
# Trust the certificate: auth0-python makes its requests with requests,
# which reads REQUESTS_CA_BUNDLE.
REQUESTS_CA_BUNDLE=$cert IDP_DOMAIN=localhost:$IDP_PORT "$work/venv/bin/python" "$here/app.py"

echo "emulate-auth0-python: ok"
