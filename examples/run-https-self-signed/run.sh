#!/bin/sh
# Starts IdPify on https with a certificate it makes itself, checks that
# curl trusts it with --cacert and refuses it without, and that a restart
# keeps the same certificate (it is saved in the data directory).
# requires: curl jq openssl
# ci: run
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

# The data directory (./data in the configuration) is in $work.
cert=$work/data/tls_cert.pem

start() {
  (cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
  pid=$!
  i=0
  until [ -f "$cert" ] && curl -sf --cacert "$cert" "$IDP/healthz" >/dev/null 2>&1; do
    kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
    sleep 0.1
  done
}
stop() {
  kill "$pid"
  wait "$pid" 2>/dev/null || true
  pid=
}
fingerprint() { openssl x509 -in "$cert" -noout -fingerprint -sha256 | sed 's/.*=//'; }

start
openssl x509 -in "$cert" -noout -subject -ext subjectAltName
first=$(fingerprint)

# Trusted with the certificate, refused without it.
issuer=$(curl -sf --cacert "$cert" "$IDP/.well-known/openid-configuration" | jq -r .issuer)
[ "$issuer" = "$IDP" ] || fail "discovery names the issuer $issuer, want $IDP"
echo "with --cacert: issuer $issuer"
if curl -sf -o /dev/null "$IDP/healthz" 2>/dev/null; then
  fail "curl trusted the self-signed certificate without --cacert"
fi
echo "without --cacert: refused, as it must be"

# A token over https, as an app would get it.
token=$(curl -sf --cacert "$cert" -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=alice -d password=alice-pass -d scope=openid "$IDP/token" | jq -r .access_token)
[ -n "$token" ] && [ "$token" != null ] || fail "no access token over https"
echo "password grant over https: an access token"

# The certificate is in the data directory, so a restart keeps it.
stop
start
second=$(fingerprint)
[ "$first" = "$second" ] || fail "the certificate changed across a restart"
echo "after a restart: the same certificate ($(printf '%s' "$first" | cut -c 1-23)...)"

echo "run-https-self-signed: ok"
