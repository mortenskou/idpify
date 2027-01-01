#!/bin/sh
# Tokens without a browser: /test/reset, /test/token with one and two
# factors, a SAML Response from /test/saml/response, and the password
# grant, which refuses a user who needs MFA.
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

auth="Authorization: Bearer $IDP_TEST_API_KEY"

# Before each test: back to a fresh start.
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$auth" "$IDP/test/reset")
[ "$code" = 204 ] || fail "/test/reset answered $code, want 204"
echo "reset: $code"

# A wrong key is refused.
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer wrong-key-wrong-key" "$IDP/test/reset")
[ "$code" = 401 ] || fail "a wrong API key got $code, want 401"
echo "wrong API key: $code"

# Tokens for alice, one factor.
resp=$(curl -sf -H "$auth" -H "Content-Type: application/json" \
  -d '{"client_id": "app", "username": "alice", "scope": "openid email"}' "$IDP/test/token")
acr=$(claims "$(printf '%s' "$resp" | jq -r .id_token)" | jq -r .acr)
[ "$acr" = 1fa ] || fail "alice's acr is $acr, want 1fa"
echo "alice via /test/token: acr=$acr"

# Tokens for bob, who has MFA, with two factors and a refresh token.
resp=$(curl -sf -H "$auth" -H "Content-Type: application/json" \
  -d '{"client_id": "app", "username": "bob", "scope": "openid offline_access", "amr": ["pwd", "otp"]}' \
  "$IDP/test/token")
idt=$(claims "$(printf '%s' "$resp" | jq -r .id_token)")
acr=$(printf '%s' "$idt" | jq -r .acr)
amr=$(printf '%s' "$idt" | jq -c .amr)
[ "$acr" = mfa ] || fail "bob's acr is $acr, want mfa"
[ "$(printf '%s' "$resp" | jq -r '.refresh_token // empty')" != "" ] || fail "no refresh token for offline_access"
echo "bob via /test/token: acr=$acr amr=$amr, with a refresh token"

# A browser test skips the sign-in form: a one-time link signs a browser
# (here curl with a cookie jar) in as alice.
link=$(curl -sf -H "$auth" -H "Content-Type: application/json" -d '{"amr": ["pwd"]}' \
  "$IDP/test/users/alice/sign-in" | jq -r .url)
code=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -c "$work/jar" "$link")
[ "$code" = "303 $IDP/account" ] || fail "the link answered $code, want 303 to /account"
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$work/jar" "$IDP/account")
[ "$code" = 200 ] || fail "/account answered $code, want 200 (signed in)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$link")
[ "$code" = 400 ] || fail "the used link answered $code, want 400"
echo "browser sign-in link: alice signed in, the link works once"

# Wait for what IdPify did instead of sleeping: the link's sign-in is an event.
user=$(curl -sf -H "$auth" "$IDP/test/events?type=sign_in&wait=5s" | jq -r '.events[-1].user')
[ "$user" = alice ] || fail "the last sign_in event is for $user, want alice"
echo "events: sign_in for $user"

# A SAML service provider's test gets the Response IdPify would post to
# its ACS URL, ready to send there as the SAMLResponse form field.
resp=$(curl -sf -H "$auth" -H "Content-Type: application/json" \
  -d '{"entity_id": "http://localhost:4000/saml/metadata", "username": "alice", "in_response_to": "_req1", "relay_state": "/home"}' \
  "$IDP/test/saml/response")
acs=$(printf '%s' "$resp" | jq -r .acs_url)
xml=$(printf '%s' "$resp" | jq -r .saml_response | base64 -d)
[ "$acs" = http://localhost:4000/saml/acs ] || fail "acs_url is $acs"
case $xml in
  *'InResponseTo="_req1"'*'>alice@example.test</saml:NameID>'*) ;;
  *) fail "the SAML Response does not answer _req1 for alice" ;;
esac
echo "SAML Response via /test/saml/response: for alice, to $acs"

# The password grant: alice gets tokens, bob would need a second factor.
token=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=alice -d password=alice-pass -d scope="openid email" "$IDP/token" | jq -r .access_token)
email=$(curl -sf -H "Authorization: Bearer $token" "$IDP/userinfo" | jq -r .email)
[ "$email" = alice@example.test ] || fail "userinfo email is $email"
echo "alice via the password grant: userinfo email=$email"
err=$(curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=bob -d password=bob-pass -d scope=openid "$IDP/token" | jq -r .error)
[ "$err" = invalid_grant ] || fail "bob's password grant got $err, want invalid_grant"
echo "bob via the password grant: $err (he needs a second factor)"

echo "ci-test-api: ok"
