#!/bin/sh
# A front-end API (api-a) gets a user's token, and exchanges it for a token
# to a downstream API (api-b) as the same user: with RFC 8693 token
# exchange, and with Entra's on-behalf-of, which also gives a refresh token.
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

# The user's token for api-a, as the web app would get it after sign-in
# (here from the test API, without a browser).
user_token=$(curl -sf -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"client_id": "web", "username": "alice", "scope": "api://api-a/access_as_user"}' \
  "$IDP/test/token" | jq -r .access_token)
echo "user token:        $(claims "$user_token" | jq -c '{aud, scope, sub, client_id}')"

# Checks that an access token is for api-b, as alice, asked for by api-a.
check_downstream() {
  at=$(claims "$1")
  [ "$(printf '%s' "$at" | jq -r .aud)" = api-b ] || fail "aud is not api-b"
  [ "$(printf '%s' "$at" | jq -r .sub)" = alice-1 ] || fail "sub is not alice-1"
  [ "$(printf '%s' "$at" | jq -r .client_id)" = api-a ] || fail "client_id is not api-a"
}

# RFC 8693: one scope of api-b. No refresh token, even with offline_access.
resp=$(curl -sf -u "api-a:$IDP_API_A_SECRET" "$IDP/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$user_token" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope="api://api-b/read offline_access")
check_downstream "$(printf '%s' "$resp" | jq -r .access_token)"
[ "$(printf '%s' "$resp" | jq -r '.refresh_token // "none"')" = none ] || fail "RFC 8693 gave a refresh token"
echo "RFC 8693:          $(claims "$(printf '%s' "$resp" | jq -r .access_token)" | jq -c '{aud, scope, sub, client_id}'), no refresh token"

# Entra on-behalf-of: all of api-b's scopes, and a refresh token for api-a.
resp=$(curl -sf -u "api-a:$IDP_API_A_SECRET" "$IDP/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d requested_token_use=on_behalf_of \
  --data-urlencode "assertion=$user_token" \
  -d scope="api://api-b/.default offline_access")
check_downstream "$(printf '%s' "$resp" | jq -r .access_token)"
refresh=$(printf '%s' "$resp" | jq -r '.refresh_token // empty')
[ -n "$refresh" ] || fail "on-behalf-of with offline_access gave no refresh token"
echo "on-behalf-of:      $(claims "$(printf '%s' "$resp" | jq -r .access_token)" | jq -c '{aud, scope, sub, client_id}'), with a refresh token"

# The refresh gives api-a a new token for api-b, and no ID token.
resp=$(curl -sf -u "api-a:$IDP_API_A_SECRET" -d grant_type=refresh_token \
  --data-urlencode "refresh_token=$refresh" "$IDP/token")
check_downstream "$(printf '%s' "$resp" | jq -r .access_token)"
[ "$(printf '%s' "$resp" | jq -r '.id_token // "none"')" = none ] || fail "the refresh gave an ID token"
echo "refresh:           a new token for api-b, no ID token"

# A client without token_exchange may not exchange.
err=$(curl -s -u "web:$IDP_WEB_SECRET" "$IDP/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$user_token" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope=api://api-b/read | jq -r .error)
echo "web exchanging:    $err"
[ "$err" = unauthorized_client ] || fail "want unauthorized_client, got $err"

echo "oidc-token-exchange: ok"
