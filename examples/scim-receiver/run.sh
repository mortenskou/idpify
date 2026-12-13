#!/bin/sh
# Starts IdPify and the SCIM receiver, provisions the users in scope, then
# creates, changes and disables a user through the test API, and checks
# what the receiver holds and what IdPify's provisioning log says.
# requires: curl jq go
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
export IDP_PORT
APP_PORT=${APP_PORT:-3000}
APP=http://localhost:$APP_PORT
export APP_PORT

# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

work=$(mktemp -d)
pid=
receiver=
cleanup() {
  status=$?
  for p in $receiver $pid; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    for f in idpify.log receiver.log; do
      [ -f "$work/$f" ] && { echo "--- $f"; cat "$work/$f"; }
    done
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}


(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

go build -o "$work/receiver" "$here/receiver/main.go"
"$work/receiver" -listen "127.0.0.1:$APP_PORT" >"$work/receiver.log" 2>&1 &
receiver=$!
i=0
until curl -s -o /dev/null "$APP/scim/v2/Users"; do
  kill -0 "$receiver" 2>/dev/null || fail "the receiver stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "the receiver did not answer"
  sleep 0.1
done

auth="Authorization: Bearer $IDP_TEST_API_KEY"
json="Content-Type: application/json"
# What the app holds, read through its own SCIM API.
app_user() {
  curl -sf -H "Authorization: Bearer $SCIM_TOKEN" -G --data-urlencode "filter=userName eq \"$1\"" \
    "$APP/scim/v2/Users" | jq -c '.Resources[0] // empty'
}
app_group_size() {
  curl -sf -H "Authorization: Bearer $SCIM_TOKEN" -G --data-urlencode "filter=displayName eq \"$1\"" \
    "$APP/scim/v2/Groups" | jq '.Resources[0].members | length'
}

echo "1. Provision now: the users in scope (members of app-users), and the group"
out=$(curl -sf -X POST -H "$auth" "$IDP/test/provisioning/app/sync")
echo "   $out"
[ "$(printf '%s' "$out" | jq .failed)" = 0 ] || fail "provisioning failed"
alice=$(app_user alice)
[ -n "$alice" ] || fail "the app has no alice"
echo "   the app has alice: $(printf '%s' "$alice" | jq -c '{userName, active, externalId, displayName}')"
[ -z "$(app_user bob)" ] || fail "bob is not in scope, but the app has him"
[ "$(app_group_size app-users)" = 1 ] || fail "app-users does not have one member"

echo "2. A new user in scope, created through the test API"
out=$(curl -sf -H "$auth" -H "$json" \
  -d '{"username": "dave", "password": "dave-pass", "email": "dave@example.test", "groups": ["app-users"]}' \
  "$IDP/test/users")
echo "   $(printf '%s' "$out" | jq -c .provisioning)"
[ "$(printf '%s' "$out" | jq '.provisioning[] | select(.target == "app") | .failed')" = 0 ] || fail "provisioning dave failed"
# The target with the wrong_token fault sends another token: the app must refuse it.
[ "$(printf '%s' "$out" | jq '.provisioning[] | select(.target == "app-wrong-token") | .failed')" != 0 ] ||
  fail "the app accepted a wrong token"
[ -n "$(app_user dave)" ] || fail "the app has no dave"
[ "$(app_group_size app-users)" = 2 ] || fail "dave is not in app-users at the app"
echo "   the app has dave, and app-users has 2 members; the wrong token was refused"

echo "3. A change, then the user disabled"
curl -sf -X PATCH -H "$auth" -H "$json" -d '{"name": "Dave Example"}' "$IDP/test/users/dave" >/dev/null
[ "$(app_user dave | jq -r .displayName)" = "Dave Example" ] || fail "the new name did not reach the app"
curl -sf -X PATCH -H "$auth" -H "$json" -d '{"disabled": true}' "$IDP/test/users/dave" >/dev/null
[ "$(app_user dave | jq -r .active)" = false ] || fail "dave is still active at the app"
echo "   the app has dave as $(app_user dave | jq -c '{displayName, active}')"

echo "4. IdPify's provisioning log, newest first"
curl -sf -H "$auth" "$IDP/test/provisioning/app/log" |
  jq -r '.[] | "   \(.method) \(.path) \(.status)"' | head -n 8

echo "scim-receiver: ok"
