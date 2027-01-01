#!/bin/sh
# Starts IdPify and the logout receiver, signs alice in to the app, and
# ends her session twice: with /logout, and by an administrator revoking
# it. Each time the receiver must have accepted a logout token.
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

# The payload of a JWT, as JSON.
claims() {
  p=$(printf '%s' "$1" | cut -d. -f2 | tr '_-' '/+')
  case $((${#p} % 4)) in
    2) p="$p==" ;;
    3) p="$p=" ;;
  esac
  printf '%s' "$p" | base64 -d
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
"$work/receiver" -issuer "$IDP" -client app -listen "127.0.0.1:$APP_PORT" >"$work/receiver.log" 2>&1 &
receiver=$!
i=0
until curl -s -o /dev/null "$APP/logouts"; do
  kill -0 "$receiver" 2>/dev/null || fail "the receiver stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "the receiver did not answer"
  sleep 0.1
done

location() { sed -n 's/^[Ll]ocation: *//p' | tr -d '\r'; }

# Signs a user in with a browser's cookie jar. With a client ID, the sign-in
# is for that app: it gets a code, which it redeems, the ID token is kept
# next to the jar (for id_token_hint at sign-out), and its sid is printed.
signin() {
  jar=$1 user=$2 password=$3 client=${4:-}
  if [ -n "$client" ]; then
    url="$IDP/authorize?response_type=code&client_id=$client&redirect_uri=$APP/callback&scope=openid&state=s1"
    next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$url" | location)
  else
    next=/login
  fi
  flow=$(curl -sf -c "$jar" -b "$jar" "$IDP$next" | sed -n 's/.*name="flow" value="\([^"]*\)".*/\1/p' | head -n 1)
  next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - --data-urlencode "flow=$flow" \
    --data-urlencode "username=$user" --data-urlencode "password=$password" "$IDP/login" | location)
  [ -n "$client" ] || return 0
  callback=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$IDP$next" | location)
  code=$(printf '%s' "$callback" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  id_token=$(curl -sf -u "$client:$IDP_CLIENT_SECRET" -d grant_type=authorization_code \
    --data-urlencode "code=$code" --data-urlencode "redirect_uri=$APP/callback" "$IDP/token" | jq -r .id_token)
  printf '%s' "$id_token" >"$jar.id_token"
  claims "$id_token" | jq -r .sid
}

logouts() { curl -sf "$APP/logouts" | jq -r 'length'; }

echo "1. alice signs in to the app, then the app signs her out at /logout"
sid=$(signin "$work/alice" alice alice-pass app)
echo "   sid in the ID token: $sid"
# With the session's ID token as id_token_hint, /logout signs out at once;
# without it, IdPify asks first.
page=$(curl -sf -c "$work/alice" -b "$work/alice" -G --data-urlencode "id_token_hint=$(cat "$work/alice.id_token")" "$IDP/logout")
[ "$(logouts)" = 1 ] || fail "the receiver got no logout token"
got=$(curl -sf "$APP/logouts" | jq -r '.[0].sid')
[ "$got" = "$sid" ] || fail "the logout token's sid is $got, want $sid"
echo "   the receiver accepted a logout token for sid $got"
printf '%s' "$page" | grep -q 'Example app' || fail "the signed-out page does not name the app"

echo "2. alice signs in again; an administrator revokes her session"
sid=$(signin "$work/alice" alice alice-pass app)
echo "   sid in the ID token: $sid"
signin "$work/admin" admin "$IDP_ADMIN_PASSWORD"
# The sessions page has a Revoke form, with a CSRF token, for every session
# but the administrator's own.
form=$(curl -sf -c "$work/admin" -b "$work/admin" "$IDP/admin/sessions")
action=$(printf '%s' "$form" | sed -n 's/.*<form method="post" action="\(\/admin\/sessions\/[^"]*\/revoke\)".*/\1/p' | head -n 1)
csrf=$(printf '%s' "$form" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$action" ] && [ -n "$csrf" ] || fail "no Revoke form on the sessions page"
code=$(curl -s -o /dev/null -w '%{http_code}' -c "$work/admin" -b "$work/admin" \
  --data-urlencode "csrf=$csrf" "$IDP$action")
[ "$code" = 303 ] || fail "the revocation answered $code"
[ "$(logouts)" = 2 ] || fail "the receiver got no logout token for the revocation"
got=$(curl -sf "$APP/logouts" | jq -r '.[1].sid')
[ "$got" = "$sid" ] || fail "the logout token's sid is $got, want $sid"
echo "   the receiver accepted a logout token for sid $got"
# The revoked session is gone: alice's browser is signed out.
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$work/alice" "$IDP/account")
[ "$code" = 303 ] || fail "alice's session still works after the revocation ($code)"
echo "   alice's browser is signed out"

echo "oidc-backchannel-logout: ok"
