#!/bin/sh
# Runs the IdPify image three ways: config.json mounted read-only (in
# memory), state in a named volume, and the configuration in IDPIFY_CONFIG.
# requires: docker curl jq
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_IMAGE=${IDPIFY_IMAGE:-ghcr.io/mortenskou/idpify:1.0.0}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
export IDP_PORT

# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

name=idpify-example-$$
volume=idpify-example-data-$$
cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && docker inspect "$name" >/dev/null 2>&1; then
    echo "--- IdPify log"
    docker logs "$name" 2>&1
  fi
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Starts a container with the given options, published on 127.0.0.1 only,
# and polls /healthz from here: the image has no shell for a health check.
start() {
  docker run -d --name "$name" -p "127.0.0.1:$IDP_PORT:8080" \
    -e IDP_PORT -e IDP_ADMIN_PASSWORD "$@" "$IDPIFY_IMAGE" >/dev/null
  i=0
  until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
    [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || fail "the container stopped"
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
    sleep 0.2
  done
}
stop() { docker rm -f "$name" >/dev/null; }
kid() { curl -sf "$IDP/jwks" | jq -r '.keys[0].kid'; }

echo "1. config.json mounted read-only, in memory"
start -v "$here/config.json:/idp/config.json:ro"
docker logs "$name" 2>&1 | grep -q 'config=config.json' || fail "the log does not name config.json"
[ "$(curl -sf "$IDP/.well-known/openid-configuration" | jq -r .issuer)" = "$IDP" ] || fail "wrong issuer"
first=$(kid)
stop
start -v "$here/config.json:/idp/config.json:ro"
second=$(kid)
stop
[ "$first" != "$second" ] || fail "in memory, a new container kept the signing key"
echo "   kid $first, then $second: a new key on every start"

echo "2. A named volume for /idp/data"
docker volume create "$volume" >/dev/null
start -v "$here/config-volume.json:/idp/config.json:ro" -v "$volume:/idp/data"
first=$(kid)
stop
start -v "$here/config-volume.json:/idp/config.json:ro" -v "$volume:/idp/data"
second=$(kid)
stop
[ "$first" = "$second" ] || fail "the signing key changed although it is in the volume"
echo "   kid $first both times: the key is kept in the volume"

echo "3. The configuration in IDPIFY_CONFIG, no file"
start -e IDPIFY_CONFIG="$(cat "$here/config.json")"
docker logs "$name" 2>&1 | grep -q 'config=IDPIFY_CONFIG' || fail "the log does not name IDPIFY_CONFIG"
echo "   $(curl -sf "$IDP/healthz") from the configuration in IDPIFY_CONFIG"
stop

echo "run-docker: ok"
