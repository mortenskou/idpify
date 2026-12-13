#!/bin/sh
# Starts IdPify twice from the same configuration and signing key, and
# checks that alice's sub, the key ID and the SAML certificate are the same.
# requires: curl jq openssl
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

# The payload of a JWT, as JSON.
claims() {
  p=$(printf '%s' "$1" | cut -d. -f2 | tr '_-' '/+')
  case $((${#p} % 4)) in
    2) p="$p==" ;;
    3) p="$p=" ;;
  esac
  printf '%s' "$p" | base64 -d
}

start() {
  (cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
  pid=$!
  i=0
  until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
    kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
    sleep 0.1
  done
}

stop() {
  kill "$pid"
  wait "$pid" || true
  pid=
}

# What a test can rely on: alice's sub, the key ID, the SAML certificate.
observe() {
  id_token=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
    -d username=alice -d password=alice-pass -d scope=openid "$IDP/token" | jq -r .id_token)
  sub=$(claims "$id_token" | jq -r .sub)
  kid=$(curl -sf "$IDP/jwks" | jq -r '.keys[0].kid')
  cert=$(curl -sf "$IDP/saml/metadata" | sed -n 's|.*<ds:X509Certificate>\([^<]*\)</ds:X509Certificate>.*|\1|p' | head -n 1)
  [ -n "$cert" ] || fail "no certificate in the SAML metadata"
  echo "sub=$sub kid=$kid certificate-sha256=$(printf '%s' "$cert" | openssl dgst -sha256 | sed 's/.*= //' | cut -c 1-16)"
}

# In a pipeline, these two files come from the pipeline's secrets.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=idpify" \
  -keyout "$work/signing.key" -out "$work/signing.crt" 2>/dev/null
IDP_SIGNING_KEY=$work/signing.key
IDP_SIGNING_CERT=$work/signing.crt

start
first=$(observe)
echo "first run:  $first"
# carol is disabled: her sign-in is refused.
err=$(curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=carol -d password=carol-pass -d scope=openid "$IDP/token" | jq -r .error)
[ "$err" = invalid_grant ] || fail "carol got $err, want invalid_grant"
echo "carol: $err"
stop

start
second=$(observe)
echo "second run: $second"
stop

[ "$first" = "$second" ] || fail "the runs differ"
case $first in
  sub=alice-1\ *) ;;
  *) fail "alice's sub is not alice-1" ;;
esac

echo "ci-seeding: ok"
