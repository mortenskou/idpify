#!/bin/sh
# Prepares a state through the test API (a user, a client fault, an
# outage), saves it as a snapshot, resets, restores the snapshot, and
# uploads a downloaded copy.
# requires: curl jq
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
expect() {
  [ "$2" = "$3" ] || fail "$1 is $2, want $3"
  echo "   $1: $2"
}
# start <config file>: starts IdPify and waits for /healthz.
start() {
  (cd "$work" && exec "$IDPIFY_BIN" -config "$1") >"$work/idpify.log" 2>&1 &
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
  wait "$pid" 2>/dev/null || true
  pid=
}
api() {
  curl -sf -H "Authorization: Bearer $IDP_TEST_API_KEY" "$@"
}

# token_of <username> <password>: the password grant's answer.
token_of() {
  curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d "username=$1" -d "password=$2" -d scope=openid "$IDP/token"
}

start "$here/config.json"

echo "1. A prepared state, saved as a snapshot"
api -H "Content-Type: application/json" -d '{"username": "dave", "password": "dave-pass-1"}' "$IDP/test/users" >/dev/null
api -X PATCH -H "Content-Type: application/json" -d '{"fault": "wrong_audience"}' "$IDP/test/clients/app"
api -H "Content-Type: application/json" -d '{"endpoints": ["userinfo"], "mode": "status", "status": 503}' "$IDP/test/outages" >/dev/null
expect "saved" "$(api -H "Content-Type: application/json" -d '{"name": "prepared"}' "$IDP/test/snapshots" | jq -r .name)" prepared

echo "2. /test/reset returns to the configuration file"
api -X POST "$IDP/test/reset"
expect "dave signs in" "$(token_of dave dave-pass-1 | jq -r '.error // .token_type')" invalid_grant
expect "the snapshot is kept" "$(api "$IDP/test/snapshots" | jq -r '.snapshots[].name')" prepared

echo "3. The restored snapshot"
api -X POST "$IDP/test/snapshots/prepared/restore"
tok=$(token_of dave dave-pass-1)
expect "dave signs in" "$(printf '%s' "$tok" | jq -r .token_type)" Bearer
aud=$(printf '%s' "$tok" | jq -r .id_token | cut -d. -f2 | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d 2>/dev/null | jq -r .aud)
expect "the ID token's aud (the wrong_audience fault)" "$aud" urn:idpify:wrong-audience
expect "outages" "$(api "$IDP/test/outages" | jq -r '.[].endpoints[]')" userinfo

echo "4. A downloaded snapshot, uploaded again"
api "$IDP/test/snapshots/prepared" >"$work/prepared.json"
expect "the file's snapshot block" "$(jq -r .snapshot.name "$work/prepared.json")" prepared
expect "uploaded" "$(api -X PUT --data-binary "@$work/prepared.json" "$IDP/test/snapshots/copy" | jq -r .name)" copy
api -X DELETE "$IDP/test/snapshots/prepared"
expect "snapshots" "$(api "$IDP/test/snapshots" | jq -r '.snapshots[].name')" copy
stop

echo "ci-snapshots: ok"
