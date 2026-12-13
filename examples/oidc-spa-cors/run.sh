#!/bin/sh
# Sends the CORS requests a browser sends for a single-page app: the
# preflight to /token from the app's origins (allowed) and from another
# origin (refused), the token request itself, userinfo and the key set.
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

# The status line and the Access-Control-Allow-Origin header of a response.
status_of() { sed -n 's/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$1" | tail -n 1; }
allow_origin_of() { sed -n 's/^[Aa]ccess-[Cc]ontrol-[Aa]llow-[Oo]rigin: *//p' "$1" | tr -d '\r'; }

# The preflight a browser sends before fetch("/token", {method: "POST"}).
preflight() {
  curl -s -o /dev/null -D "$work/headers" -X OPTIONS -H "Origin: $1" \
    -H "Access-Control-Request-Method: POST" -H "Access-Control-Request-Headers: content-type" \
    "$IDP/token"
  echo "preflight from $1: $(status_of "$work/headers") $(allow_origin_of "$work/headers")"
}

# The redirect URI's origin, and the origin in allowed_origins.
for origin in http://localhost:5173 http://localhost:4173; do
  preflight "$origin"
  [ "$(status_of "$work/headers")" = 204 ] || fail "the preflight from $origin was refused"
  [ "$(allow_origin_of "$work/headers")" = "$origin" ] || fail "no Access-Control-Allow-Origin for $origin"
done
# An origin the client does not have.
preflight http://localhost:8000
[ "$(status_of "$work/headers")" = 403 ] || fail "the preflight from another origin was not refused"
[ -z "$(allow_origin_of "$work/headers")" ] || fail "another origin got Access-Control-Allow-Origin"

# The token request itself from another origin is refused before anything
# is used up; IdPify says how to allow the origin.
error=$(curl -s -H "Origin: http://localhost:8000" -d grant_type=authorization_code \
  -d client_id=spa -d code=a-code "$IDP/token" | jq -r .error_description)
echo "token request from http://localhost:8000: $error"
case $error in
  *"not allowed for client spa"*) ;;
  *) fail "the token request from another origin was not refused" ;;
esac

# userinfo answers the app's origin, for a token of the spa client.
token=$(curl -sf -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"client_id": "spa", "username": "alice", "scope": "openid email"}' "$IDP/test/token" | jq -r .access_token)
email=$(curl -sf -D "$work/headers" -H "Origin: http://localhost:5173" -H "Authorization: Bearer $token" \
  "$IDP/userinfo" | jq -r .email)
[ "$(allow_origin_of "$work/headers")" = http://localhost:5173 ] || fail "userinfo did not allow the app's origin"
echo "userinfo from http://localhost:5173: $email, Access-Control-Allow-Origin $(allow_origin_of "$work/headers")"

# Discovery and the key set are for everyone.
curl -sf -o /dev/null -D "$work/headers" -H "Origin: http://localhost:8000" "$IDP/jwks"
[ "$(allow_origin_of "$work/headers")" = "*" ] || fail "the key set did not answer *"
echo "jwks from any origin: Access-Control-Allow-Origin *"

echo "oidc-spa-cors: ok"
