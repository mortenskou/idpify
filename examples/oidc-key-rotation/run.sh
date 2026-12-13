#!/bin/sh
# Rotates the signing key and retires the old one, through the test API,
# and shows what an app sees: the JWKS with two keys and then one, and a
# token signed before the rotation that verifies until the retirement.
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

(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

test_api="Authorization: Bearer $IDP_TEST_API_KEY"
token() {
  curl -sf -H "$test_api" -H "Content-Type: application/json" \
    -d '{"client_id": "app", "username": "alice", "scope": "openid email"}' "$IDP/test/token" | jq -r .access_token
}
# The kid in a JWT's header.
kid_of() {
  p=$(printf '%s' "$1" | cut -d. -f1 | tr '_-' '/+')
  case $((${#p} % 4)) in
    2) p="$p==" ;;
    3) p="$p=" ;;
  esac
  printf '%s' "$p" | base64 -d | jq -r .kid
}
kids() { curl -sf "$IDP/jwks" | jq -r '[.keys[].kid] | join(" ")'; }
# IdPify's own check of a token: userinfo answers 200 or 401.
userinfo() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" "$IDP/userinfo"; }

cache=$(curl -sf -D - -o /dev/null "$IDP/jwks" | sed -n 's/^[Cc]ache-[Cc]ontrol: *//p' | tr -d '\r')
echo "jwks Cache-Control: $cache (an app may keep it that long)"

old=$(token)
old_kid=$(kid_of "$old")
echo "before:  jwks [$(kids)], token signed with $old_kid"
[ "$(kids)" = "$old_kid" ] || fail "want one key before the rotation"

# Rotate: a new key signs, the old one is still published.
resp=$(curl -sf -X POST -H "$test_api" "$IDP/test/keys/rotate")
current=$(printf '%s' "$resp" | jq -r .current)
[ "$(printf '%s' "$resp" | jq -r .previous)" = "$old_kid" ] || fail "the previous key is not the old one"
[ "$(kids)" = "$current $old_kid" ] || fail "want the new key first, then the old one; got $(kids)"
new=$(token)
[ "$(kid_of "$new")" = "$current" ] || fail "a new token is not signed with the new key"
code=$(userinfo "$old")
[ "$code" = 200 ] || fail "the token from before the rotation got $code, want 200"
echo "rotate:  jwks [$(kids)], new tokens signed with $current, the old token still works ($code)"

# Retire: only the new key is published; the old token is refused.
curl -sf -o /dev/null -X POST -H "$test_api" "$IDP/test/keys/retire"
[ "$(kids)" = "$current" ] || fail "want only the new key after retiring; got $(kids)"
code=$(userinfo "$old")
[ "$code" = 401 ] || fail "the token signed with the retired key got $code, want 401"
active=$(curl -sf -u "app:$IDP_CLIENT_SECRET" --data-urlencode "token=$old" "$IDP/introspect" | jq -r .active)
[ "$active" = false ] || fail "introspection says the old token is active"
code_new=$(userinfo "$new")
[ "$code_new" = 200 ] || fail "the new token got $code_new"
echo "retire:  jwks [$(kids)], the old token is refused ($code, introspection active=$active), the new one works ($code_new)"

echo "oidc-key-rotation: ok"
