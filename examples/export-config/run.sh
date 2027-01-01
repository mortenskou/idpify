#!/bin/sh
# Adds a user through the test API, exports the configuration with
# credentials, starts IdPify again from the exported file and signs the
# user in there.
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
# signs_in <username> <password>: the password grant's token type.
signs_in() {
  curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d "username=$1" -d "password=$2" -d scope=openid "$IDP/token" | jq -r .token_type
}

echo "1. A user added while IdPify runs"
start "$here/config.json"
api -H "Content-Type: application/json" -d '{"username": "dave", "password": "dave-pass-1", "email": "dave@example.com"}' "$IDP/test/users" >/dev/null
expect "dave signs in" "$(signs_in dave dave-pass-1)" Bearer

echo "2. The export, plain and with credentials"
plain=$(api "$IDP/test/config")
expect "dave's password in the plain export" "$(printf '%s' "$plain" | jq -r '.users[] | select(.username == "dave") | .password')" '${IDP_USER_DAVE_PASSWORD}'
api "$IDP/test/config?credentials=true" >"$work/exported.json"
expect "dave's password hash" "$(jq -r '.users[] | select(.username == "dave") | .password_hash | split("$")[0]' "$work/exported.json")" pbkdf2-sha256
stop

echo "3. IdPify started from the exported file"
start "$work/exported.json"
expect "dave signs in" "$(signs_in dave dave-pass-1)" Bearer
expect "alice signs in" "$(signs_in alice alice-pass)" Bearer
stop

echo "export-config: ok"
