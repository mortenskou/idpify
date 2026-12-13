#!/bin/sh
# Client credentials for an API: the token's aud and scope, and the errors
# for a scope the API does not expose and for a wrong secret.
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

# All of the orders API's scopes.
resp=$(curl -sf -u "reporting:$IDP_REPORTING_SECRET" -d grant_type=client_credentials \
  -d scope=api://orders/.default "$IDP/token")
printf '%s' "$resp" | jq -c '{token_type, scope, expires_in, refresh_token}'
[ "$(printf '%s' "$resp" | jq -r '.refresh_token // "none"')" = none ] || fail "client credentials gave a refresh token"
at=$(claims "$(printf '%s' "$resp" | jq -r .access_token)")
printf '%s' "$at" | jq -c '{aud, scope, client_id, sub}'
[ "$(printf '%s' "$at" | jq -r .aud)" = orders ] || fail "aud is not orders"
[ "$(printf '%s' "$at" | jq -r .scope)" = "read write" ] || fail "scope is not \"read write\""
[ "$(printf '%s' "$at" | jq -r .client_id)" = reporting ] || fail "client_id is not reporting"

# One scope.
at=$(claims "$(curl -sf -u "reporting:$IDP_REPORTING_SECRET" -d grant_type=client_credentials \
  -d scope=api://orders/read "$IDP/token" | jq -r .access_token)")
[ "$(printf '%s' "$at" | jq -r .scope)" = read ] || fail "api://orders/read did not give scope read"
echo "api://orders/read: scope=$(printf '%s' "$at" | jq -r .scope)"

# A scope the API does not expose, and a wrong secret.
out=$(curl -s -w ' %{http_code}' -u "reporting:$IDP_REPORTING_SECRET" -d grant_type=client_credentials \
  -d scope=api://orders/delete "$IDP/token")
echo "api://orders/delete: $out"
case $out in
  *'"invalid_scope"'*' 400') ;;
  *) fail "want 400 invalid_scope" ;;
esac
out=$(curl -s -w ' %{http_code}' -u "reporting:wrong-secret" -d grant_type=client_credentials \
  -d scope=api://orders/.default "$IDP/token")
echo "wrong secret: $out"
case $out in
  *'"invalid_client"'*' 401') ;;
  *) fail "want 401 invalid_client" ;;
esac

echo "oidc-client-credentials: ok"
