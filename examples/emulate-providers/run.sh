#!/bin/sh
# Starts IdPify once per emulation profile (configs/<profile>.json) and
# checks the provider-shaped surface with curl: the discovery document and
# its issuer, the key URL, and tokens from the provider's token path.
# Give profile names as arguments to check only those.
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

start() {
  (cd "$work" && exec "$IDPIFY_BIN" -config "$here/configs/$1.json") >"$work/idpify.log" 2>&1 &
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

# expect <what> <got> <want>
expect() {
  [ "$2" = "$3" ] || fail "$1 is $2, want $3"
  echo "   $1: $2"
}
# Checks a discovery document: its issuer, and that its key URL serves keys.
discovery() {
  doc=$(curl -sf "$1") || fail "no discovery document at $1"
  expect "discovery issuer" "$(printf '%s' "$doc" | jq -r .issuer)" "$2"
  jwks=$(printf '%s' "$doc" | jq -r .jwks_uri)
  n=$(curl -sf "$jwks" | jq '.keys | length')
  [ "$n" -ge 1 ] || fail "no keys at $jwks"
  echo "   keys at $jwks: $n"
}
# The password grant (test mode) at a token path, as the app's client.
password_grant() {
  curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d username=alice -d password=alice-pass "$@"
}
# Tokens for alice from the test API, for a provider without a password grant.
test_token() {
  curl -sf -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
    -d "{\"client_id\": \"app\", \"username\": \"alice\", \"scope\": \"$1\"}" "$IDP/test/token"
}
# The error a token path answers to the password grant.
refused_password() {
  curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d username=alice -d password=alice-pass "$1" | jq -r .error
}

check_entra() {
  tenant=6f1c2e4a-0b9d-4c3e-8a7f-123456789abc
  discovery "$IDP/$tenant/v2.0/.well-known/openid-configuration" "$IDP/$tenant/v2.0"
  tokens=$(password_grant -d scope=openid "$IDP/$tenant/oauth2/v2.0/token")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  expect "ID token iss" "$(printf '%s' "$idt" | jq -r .iss)" "$IDP/$tenant/v2.0"
  expect "ID token tid" "$(printf '%s' "$idt" | jq -r .tid)" "$tenant"
  expect "ID token ver" "$(printf '%s' "$idt" | jq -r .ver)" "2.0"
}

check_cognito() {
  pool=us-east-1_Example1
  discovery "$IDP/$pool/.well-known/openid-configuration" "$IDP/$pool"
  expect "key URL" "$jwks" "$IDP/$pool/.well-known/jwks.json"
  # Cognito's /oauth2/token has no password grant, so the tokens come from the
  # test API; the refresh then goes to Cognito's path.
  expect "password grant at /oauth2/token" "$(refused_password "$IDP/oauth2/token")" unsupported_grant_type
  tokens=$(test_token openid)
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  at=$(claims "$(printf '%s' "$tokens" | jq -r .access_token)")
  expect "ID token token_use" "$(printf '%s' "$idt" | jq -r .token_use)" id
  expect "ID token cognito:username" "$(printf '%s' "$idt" | jq -r '.["cognito:username"]')" alice
  expect "access token token_use" "$(printf '%s' "$at" | jq -r .token_use)" access
  # Cognito gives a refresh token without offline_access.
  refresh=$(printf '%s' "$tokens" | jq -r '.refresh_token // empty')
  [ -n "$refresh" ] || fail "no refresh token"
  echo "   a refresh token without offline_access"
  again=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=refresh_token -d refresh_token="$refresh" "$IDP/oauth2/token")
  idt=$(claims "$(printf '%s' "$again" | jq -r .id_token)")
  expect "refreshed at /oauth2/token, ID token token_use" "$(printf '%s' "$idt" | jq -r .token_use)" id
}

check_okta() {
  as=$IDP/oauth2/default
  discovery "$as/.well-known/openid-configuration" "$as"
  expect "key URL" "$jwks" "$as/v1/keys"
  tokens=$(password_grant -d scope="openid email" "$as/v1/token")
  at=$(claims "$(printf '%s' "$tokens" | jq -r .access_token)")
  expect "access token aud" "$(printf '%s' "$at" | jq -r .aud)" api://default
  expect "access token scp" "$(printf '%s' "$at" | jq -c .scp)" '["openid","email"]'
  expect "access token cid" "$(printf '%s' "$at" | jq -r .cid)" app
}

check_auth0() {
  discovery "$IDP/.well-known/openid-configuration" "$IDP/"
  expect "key URL" "$jwks" "$IDP/.well-known/jwks.json"
  # Auth0 SDKs send JSON to /oauth/token; audience names the API.
  tokens=$(curl -sf -H "Content-Type: application/json" -d "{\"grant_type\": \"password\",
    \"client_id\": \"app\", \"client_secret\": \"$IDP_CLIENT_SECRET\", \"username\": \"alice\",
    \"password\": \"alice-pass\", \"scope\": \"openid read:orders\", \"audience\": \"https://api.example.com/\"}" \
    "$IDP/oauth/token")
  at=$(claims "$(printf '%s' "$tokens" | jq -r .access_token)")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  expect "ID token sub" "$(printf '%s' "$idt" | jq -r .sub)" "auth0|alice-1"
  expect "access token aud" "$(printf '%s' "$at" | jq -c .aud)" "[\"https://api.example.com/\",\"$IDP/userinfo\"]"
  expect "access token scope" "$(printf '%s' "$at" | jq -r .scope)" "openid read:orders"
}

check_google() {
  discovery "$IDP/.well-known/openid-configuration" https://accounts.google.com
  expect "key URL" "$jwks" "$IDP/oauth2/v3/certs"
  n=$(curl -sf "$IDP/oauth2/v1/certs" | jq 'length')
  [ "$n" -ge 1 ] || fail "no PEM certificates at /oauth2/v1/certs"
  echo "   PEM certificates at $IDP/oauth2/v1/certs: $n"
  # /token is Google's token endpoint here, and Google has no password grant:
  # the tokens come from the test API.
  expect "password grant at /token" "$(refused_password "$IDP/token")" unsupported_grant_type
  tokens=$(test_token "openid email")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  expect "ID token iss" "$(printf '%s' "$idt" | jq -r .iss)" https://accounts.google.com
  printf '%s' "$idt" | jq -r .sub | grep -Eq '^[0-9]{21}$' || fail "sub is not 21 digits"
  echo "   ID token sub: $(printf '%s' "$idt" | jq -r .sub) (21 digits)"
  # Google's access tokens are opaque; tokeninfo describes them.
  access=$(printf '%s' "$tokens" | jq -r .access_token)
  case $access in *.*.*) fail "the access token is a JWT, not opaque" ;; esac
  expect "tokeninfo email" "$(curl -sf "$IDP/tokeninfo?access_token=$access" | jq -r .email)" alice@example.test
}

check_firebase() {
  project=demo-idpify
  key=test-only-firebase-api-key
  discovery "$IDP/$project/.well-known/openid-configuration" "https://securetoken.google.com/$project"
  n=$(curl -sf "$IDP/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com" | jq 'length')
  [ "$n" -ge 1 ] || fail "no certificates in the certificate map"
  echo "   certificate map: $n"
  # The Identity Toolkit sign-in the Firebase client SDKs make.
  resp=$(curl -sf -H "Content-Type: application/json" \
    -d '{"email": "alice@example.test", "password": "alice-pass", "returnSecureToken": true}' \
    "$IDP/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=$key")
  expect "signInWithPassword localId" "$(printf '%s' "$resp" | jq -r .localId)" alice-1
  idt=$(claims "$(printf '%s' "$resp" | jq -r .idToken)")
  expect "ID token iss" "$(printf '%s' "$idt" | jq -r .iss)" "https://securetoken.google.com/$project"
  expect "ID token aud" "$(printf '%s' "$idt" | jq -r .aud)" "$project"
  expect "ID token sign_in_provider" "$(printf '%s' "$idt" | jq -r .firebase.sign_in_provider)" password
  err=$(curl -s -H "Content-Type: application/json" -d '{"email": "alice@example.test", "password": "wrong"}' \
    "$IDP/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=$key" | jq -r .error.message)
  expect "a wrong password" "$err" INVALID_LOGIN_CREDENTIALS
}

check_keycloak() {
  realm=$IDP/realms/shop
  discovery "$realm/.well-known/openid-configuration" "$realm"
  expect "key URL" "$jwks" "$realm/protocol/openid-connect/certs"
  tokens=$(password_grant -d scope=openid "$realm/protocol/openid-connect/token")
  at=$(claims "$(printf '%s' "$tokens" | jq -r .access_token)")
  expect "access token azp" "$(printf '%s' "$at" | jq -r .azp)" app
  expect "access token aud" "$(printf '%s' "$at" | jq -c .aud)" '["orders","account"]'
  expect "access token resource_access.orders" "$(printf '%s' "$at" | jq -c .resource_access.orders.roles)" '["reader"]'
  expect "access token preferred_username" "$(printf '%s' "$at" | jq -r .preferred_username)" alice
  expect "refresh token typ" "$(claims "$(printf '%s' "$tokens" | jq -r .refresh_token)" | jq -r .typ)" Refresh
  err=$(curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d username=alice -d password=wrong \
    "$realm/protocol/openid-connect/token" | jq -r .error_description)
  expect "a wrong password" "$err" "Invalid user credentials"
}

check_apple() {
  discovery "$IDP/.well-known/openid-configuration" https://appleid.apple.com
  expect "key URL" "$jwks" "$IDP/auth/keys"
  # Apple's token path has the code and refresh grants only, and answers
  # an error with nothing but its code: the tokens come from the test API.
  expect "password grant at /auth/token" "$(curl -s -d grant_type=password -d client_id=app "$IDP/auth/token")" '{"error":"unsupported_grant_type"}'
  tokens=$(test_token "openid email")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  expect "ID token iss" "$(printf '%s' "$idt" | jq -r .iss)" https://appleid.apple.com
  printf '%s' "$idt" | jq -r .sub | grep -Eq '^[0-9]{6}\.[0-9a-f]{32}\.[0-9]{4}$' || fail "sub is not in Apple's form"
  echo "   ID token sub: $(printf '%s' "$idt" | jq -r .sub)"
  expect "ID token nonce_supported" "$(printf '%s' "$idt" | jq -r .nonce_supported)" true
}

check_b2c() {
  authority=$IDP/contosob2c.onmicrosoft.com/B2C_1_signupsignin1
  discovery "$authority/v2.0/.well-known/openid-configuration" "$IDP/8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab/v2.0/"
  expect "key URL" "$jwks" "$authority/discovery/v2.0/keys"
  # B2C has the password grant only through ROPC user flows: the tokens
  # come from the test API, without a policy.
  err=$(curl -s -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d username=alice -d password=alice-pass "$authority/oauth2/v2.0/token")
  expect "password grant at the policy" "$(printf '%s' "$err" | jq -r .error)" unsupported_grant_type
  expect "its code" "$(printf '%s' "$err" | jq -r .error_description | head -n 1 | cut -c1-11)" AADB2C90086
  tokens=$(test_token "openid")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  expect "ID token ver" "$(printf '%s' "$idt" | jq -r .ver)" "1.0"
  expect "ID token emails" "$(printf '%s' "$idt" | jq -c .emails)" '["alice@example.test"]'
  expect "ID token sub is the oid" "$(printf '%s' "$idt" | jq -r '.sub == .oid')" true
}

check_adfs() {
  discovery "$IDP/adfs/.well-known/openid-configuration" "$IDP/adfs"
  expect "key URL" "$jwks" "$IDP/adfs/discovery/keys"
  expect "access_token_issuer" "$(curl -s "$IDP/adfs/.well-known/openid-configuration" | jq -r .access_token_issuer)" "http://localhost/adfs/services/trust"
  tokens=$(test_token "openid")
  idt=$(claims "$(printf '%s' "$tokens" | jq -r .id_token)")
  at=$(claims "$(printf '%s' "$tokens" | jq -r .access_token)")
  expect "ID token upn" "$(printf '%s' "$idt" | jq -r .upn)" "alice@localhost"
  expect "access token iss" "$(printf '%s' "$at" | jq -r .iss)" "http://localhost/adfs/services/trust"
  expect "access token aud" "$(printf '%s' "$at" | jq -r .aud)" "urn:microsoft:userinfo"
}

check_github() {
  # GitHub is OAuth 2.0 without discovery: the user comes from its REST API.
  tokens=$(test_token "read:user user:email")
  at=$(printf '%s' "$tokens" | jq -r .access_token)
  expect "token prefix" "$(printf '%s' "$at" | cut -c1-4)" gho_
  user=$(curl -sf -H "Authorization: token $at" "$IDP/api/v3/user")
  expect "/api/v3/user login" "$(printf '%s' "$user" | jq -r .login)" alice
  expect "/api/v3/user id is a number" "$(printf '%s' "$user" | jq -r '.id | type')" number
  err=$(curl -s -d client_id=app -d client_secret=wrong -d code=x -H "Accept: application/json" "$IDP/login/oauth/access_token")
  expect "wrong secret" "$(printf '%s' "$err" | jq -r .error)" incorrect_client_credentials
  xml=$(curl -s -d client_id=app -d client_secret=wrong -d code=x -H "Accept: application/xml" "$IDP/login/oauth/access_token")
  expect "XML answer" "$(printf '%s' "$xml" | cut -c1-7)" "<OAuth>"
}

[ "$#" -gt 0 ] || set -- entra cognito okta auth0 google firebase keycloak apple b2c adfs github
for profile in "$@"; do
  echo "$profile:"
  start "$profile"
  "check_$profile"
  stop
done

echo "emulate-providers: ok"
