#!/bin/sh
# The authorization code flow with PKCE, step by step, against a running
# IdPify. curl plays the web app and the browser; the cookie jar is the
# browser's. Needs IDP_CLIENT_SECRET; IDP_PORT if not 8080.
set -eu

IDP=http://localhost:${IDP_PORT:-8080}
client_id=web
redirect_uri=http://localhost:3000/callback

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# The payload of a JWT, as JSON.
claims() {
  p=$(printf '%s' "$1" | cut -d. -f2 | tr '_-' '/+')
  case $((${#p} % 4)) in
    2) p="$p==" ;;
    3) p="$p=" ;;
  esac
  printf '%s' "$p" | base64 -d
}
# The value of a query parameter in a URL.
param() { printf '%s' "$1" | sed -n "s/.*[?&]$2=\([^&]*\).*/\1/p"; }
# The Location header of a response.
location() { sed -n 's/^[Ll]ocation: *//p' | tr -d '\r'; }

jar=$(mktemp)
trap 'rm -f "$jar"' EXIT

echo "1. Discovery"
disc=$(curl -sf "$IDP/.well-known/openid-configuration")
authorize=$(printf '%s' "$disc" | jq -r .authorization_endpoint)
token_endpoint=$(printf '%s' "$disc" | jq -r .token_endpoint)
userinfo=$(printf '%s' "$disc" | jq -r .userinfo_endpoint)
echo "   authorize: $authorize"
echo "   token:     $token_endpoint"

echo "2. PKCE, state and nonce"
verifier=$(openssl rand 32 | b64url)
challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | b64url)
state=$(openssl rand -hex 16)
nonce=$(openssl rand -hex 16)
echo "   code_challenge: $challenge"

echo "3. The authorization request, and signing in"
url="$authorize?response_type=code&client_id=$client_id&redirect_uri=$redirect_uri"
url="$url&scope=openid%20email%20profile%20offline_access&state=$state&nonce=$nonce"
url="$url&code_challenge=$challenge&code_challenge_method=S256"
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$url" | location)
# IdPify sends the browser to its sign-in page; the form carries a flow ID.
flow=$(curl -sf -c "$jar" -b "$jar" "$IDP$next" | sed -n 's/.*name="flow" value="\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$flow" ] || fail "no sign-in form"
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - --data-urlencode "flow=$flow" \
  --data-urlencode username=alice --data-urlencode password=alice-pass "$IDP/login" | location)
# After the sign-in, IdPify resumes the request and redirects to the app.
callback=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$IDP$next" | location)
echo "   redirect: $(printf '%s' "$callback" | cut -c 1-60)..."
case $callback in
  "$redirect_uri"?*) ;;
  *) fail "not redirected to the app: $callback" ;;
esac
[ "$(param "$callback" state)" = "$state" ] || fail "state does not match"
code=$(param "$callback" code)

echo "4. The token request"
tokens=$(curl -sf -u "$client_id:$IDP_CLIENT_SECRET" -d grant_type=authorization_code \
  --data-urlencode "code=$code" --data-urlencode "redirect_uri=$redirect_uri" \
  --data-urlencode "code_verifier=$verifier" "$token_endpoint")
echo "   token_type: $(printf '%s' "$tokens" | jq -r .token_type), expires_in: $(printf '%s' "$tokens" | jq -r .expires_in)"

echo "5. The ID token and userinfo"
idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
printf '%s' "$idt" | jq -c '{iss, sub, aud, nonce, email, amr}' | sed 's/^/   /'
[ "$(printf '%s' "$idt" | jq -r .sub)" = alice-1 ] || fail "sub is not alice-1"
[ "$(printf '%s' "$idt" | jq -r .aud)" = "$client_id" ] || fail "aud is not $client_id"
[ "$(printf '%s' "$idt" | jq -r .nonce)" = "$nonce" ] || fail "nonce does not match"
access=$(printf '%s' "$tokens" | jq -r .access_token)
email=$(curl -sf -H "Authorization: Bearer $access" "$userinfo" | jq -r .email)
echo "   userinfo email: $email"
[ "$email" = alice@example.test ] || fail "userinfo email is $email"

echo "6. A refresh, and the code used again"
refresh=$(printf '%s' "$tokens" | jq -r .refresh_token)
new=$(curl -sf -u "$client_id:$IDP_CLIENT_SECRET" -d grant_type=refresh_token \
  --data-urlencode "refresh_token=$refresh" "$token_endpoint" | jq -r .access_token)
[ -n "$new" ] && [ "$new" != "$access" ] || fail "no new access token"
echo "   new access token: $(printf '%s' "$new" | cut -c 1-20)..."
err=$(curl -s -u "$client_id:$IDP_CLIENT_SECRET" -d grant_type=authorization_code \
  --data-urlencode "code=$code" --data-urlencode "redirect_uri=$redirect_uri" \
  --data-urlencode "code_verifier=$verifier" "$token_endpoint" | jq -r .error)
echo "   the code again: $err"
[ "$err" = invalid_grant ] || fail "a used code got $err, want invalid_grant"
