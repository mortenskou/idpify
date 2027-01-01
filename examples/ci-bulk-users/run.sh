#!/bin/sh
# Generates 1000 users through the test API on a server with a lowered
# password hashing cost, imports more from CSV, and shows that an import
# with a username that exists creates nothing.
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
# status_of <curl arguments>: the HTTP status of a test API call.
status_of() {
  curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $IDP_TEST_API_KEY" "$@"
}

# token_of <username> <password>: the password grant's answer.
token_of() {
  curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d "username=$1" -d "password=$2" -d scope=openid "$IDP/token"
}

start "$here/config.json"

echo "1. 1000 generated users"
out=$(api -H "Content-Type: application/json" \
  -d '{"count": 1000, "username": "load{n}", "password": "pw-{n}", "email": "load{n}@example.com", "groups": ["load"]}' \
  "$IDP/test/users/generate")
expect "created" "$(printf '%s' "$out" | jq -r .created)" 1000
expect "the first and the last" "$(printf '%s' "$out" | jq -r '[.users[0].username, .users[-1].username] | join(" ")')" "load0001 load1000"
expect "load0500 signs in" "$(token_of load0500 pw-0500 | jq -r '.error // .token_type')" Bearer

echo "2. Users from a CSV file"
printf 'username,password,email,groups,claim:department\ncarol,carol-pass-1,carol@example.com,staff;eng,R&D\ndave,dave-pass-1,dave@example.com,staff,Sales\n' >"$work/users.csv"
out=$(api -H "Content-Type: text/csv" --data-binary "@$work/users.csv" "$IDP/test/users/import")
expect "created" "$(printf '%s' "$out" | jq -r '[.users[].username] | join(" ")')" "carol dave"
expect "carol signs in" "$(token_of carol carol-pass-1 | jq -r '.error // .token_type')" Bearer

echo "3. All or none"
printf 'username,password\nerin,erin-pass-1\nalice,alice-pass-2\n' >"$work/again.csv"
expect "an import with alice" "$(status_of -H "Content-Type: text/csv" --data-binary "@$work/again.csv" "$IDP/test/users/import")" 409
expect "erin signs in" "$(token_of erin erin-pass-1 | jq -r '.error // .token_type')" invalid_grant
stop

echo "ci-bulk-users: ok"
