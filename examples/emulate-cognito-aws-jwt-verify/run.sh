#!/bin/sh
# Makes a TLS certificate for the Cognito host name, starts IdPify with
# Docker Compose under that name, and runs verify.mjs in a Node container
# on the same network. CI only checks that verify.mjs parses.
# requires: docker curl openssl
# ci: syntax
set -eu

here=$(cd "$(dirname "$0")" && pwd)
host=cognito-idp.us-east-1.amazonaws.com
project=idpify-example-$$

work=$(mktemp -d)
CERT_DIR=$work/certs
export CERT_DIR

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
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# A certificate for the host name the verifier calls, trusted by the Node
# container through NODE_EXTRA_CA_CERTS. Test only: made here, never kept.
mkdir -p "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$host" \
  -addext "subjectAltName=DNS:$host" \
  -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" 2>/dev/null
chmod 755 "$work" "$CERT_DIR"
chmod 644 "$CERT_DIR/tls.key" "$CERT_DIR/tls.crt"

compose up -d idp
# The image has no shell for a health check: poll from here, under the
# certificate's name.
i=0
until curl -sf --cacert "$CERT_DIR/tls.crt" --resolve "$host:8443:127.0.0.1" \
  "https://$host:8443/healthz" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 150 ] || fail "IdPify did not answer /healthz"
  sleep 0.2
done

compose run --rm verify

echo "emulate-cognito-aws-jwt-verify: ok"
