#!/bin/sh
# Makes a TLS certificate for the host name idp, starts IdPify with the
# Entra ID profile on port 443 with Docker Compose, and runs app.py with
# MSAL for Python in a container on the same network: client credentials,
# the password flow, on-behalf-of and its refresh. CI only parses app.py.
# requires: docker curl openssl
# ci: syntax
set -eu

here=$(cd "$(dirname "$0")" && pwd)
project=idpify-example-$$

# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

CERTS_DIR=$(mktemp -d)
export CERTS_DIR
compose() {
  docker compose -p "$project" -f "$here/compose.yaml" --env-file "$here/example.env" "$@"
}
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- Compose logs"
    compose logs --no-color || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$CERTS_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# A certificate for the name the app uses to reach IdPify, made before
# IdPify starts so the app can trust it.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=idp" \
  -addext "subjectAltName=DNS:idp" -keyout "$CERTS_DIR/tls.key" -out "$CERTS_DIR/tls.crt" 2>/dev/null
chmod 644 "$CERTS_DIR/tls.key" "$CERTS_DIR/tls.crt"
chmod 755 "$CERTS_DIR"

compose up -d idp
# The image has no shell for a health check: poll from here.
i=0
until curl -sf --cacert "$CERTS_DIR/tls.crt" --resolve idp:8443:127.0.0.1 https://idp:8443/healthz >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 150 ] || fail "IdPify did not answer /healthz"
  sleep 0.2
done

compose run --rm app

echo "emulate-entra-msal-python: ok"
