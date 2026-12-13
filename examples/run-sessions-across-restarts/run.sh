#!/bin/sh
# Signs alice in with a browser session and a refresh token, restarts
# IdPify, and checks what survived: with sessions.persist both, without it
# neither.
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
location() { sed -n 's/^[Ll]ocation: *//p' | tr -d '\r'; }

# Starts IdPify with a configuration, its data directory under $work/$2.
start() {
  mkdir -p "$work/$2"
  (cd "$work/$2" && exec "$IDPIFY_BIN" -config "$here/$1") >>"$work/idpify.log" 2>&1 &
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

# Signs alice in with the browser's cookie jar $1 and prints the refresh
# token the app gets.
sign_in() {
  state=$(openssl rand -hex 8)
  next=$(curl -s -c "$1" -b "$1" -o /dev/null -D - \
    "$IDP/authorize?response_type=code&client_id=web&redirect_uri=http://localhost:3000/callback&scope=openid%20offline_access&state=$state" | location)
  flow=$(curl -sf -c "$1" -b "$1" "$IDP$next" | sed -n 's/.*name="flow" value="\([^"]*\)".*/\1/p' | head -n 1)
  next=$(curl -s -c "$1" -b "$1" -o /dev/null -D - --data-urlencode "flow=$flow" \
    --data-urlencode username=alice --data-urlencode password=alice-pass "$IDP/login" | location)
  callback=$(curl -s -c "$1" -b "$1" -o /dev/null -D - "$IDP$next" | location)
  code=$(printf '%s' "$callback" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  curl -sf -u "web:$IDP_CLIENT_SECRET" -d grant_type=authorization_code --data-urlencode "code=$code" \
    -d redirect_uri=http://localhost:3000/callback "$IDP/token" | jq -r .refresh_token
}

# 200 when the browser is still signed in, 303 (to the sign-in page) when not.
account() { curl -s -b "$1" -o /dev/null -w '%{http_code}' "$IDP/account"; }

# The answer to a refresh: a new refresh token, or the error.
refresh() {
  curl -s -u "web:$IDP_CLIENT_SECRET" -d grant_type=refresh_token --data-urlencode "refresh_token=$1" \
    "$IDP/token" | jq -r '.refresh_token // .error'
}

echo "With sessions.persist:"
start config.json persist
rt=$(sign_in "$work/jar1")
[ "$(account "$work/jar1")" = 200 ] || fail "not signed in"
stop
start config.json persist
code=$(account "$work/jar1")
echo "  after a restart, the account page answers $code"
[ "$code" = 200 ] || fail "the session did not survive the restart"
new=$(refresh "$rt")
echo "  the refresh token from before the restart gives $(printf '%s' "$new" | cut -c 1-12)..."
[ "$new" != invalid_grant ] && [ -n "$new" ] || fail "the refresh token did not survive the restart"
again=$(refresh "$rt")
echo "  the same refresh token again: $again (it was used once)"
[ "$again" = invalid_grant ] || fail "a used refresh token was accepted again"
[ -f "$work/persist/data/sessions.json" ] || fail "no data/sessions.json"
stop

echo "Without it:"
start config-no-persist.json no-persist
rt=$(sign_in "$work/jar2")
stop
start config-no-persist.json no-persist
code=$(account "$work/jar2")
echo "  after a restart, the account page answers $code (back to the sign-in page)"
[ "$code" = 303 ] || fail "the session survived without persistence"
again=$(refresh "$rt")
echo "  the refresh token from before the restart: $again"
[ "$again" = invalid_grant ] || fail "the refresh token survived without persistence"
stop

echo "run-sessions-across-restarts: ok"
