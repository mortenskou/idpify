#!/bin/sh
# Example tests: replace them with your own. They read the issuer from
# discovery and get alice's user info with a token from the password grant.
#   IDP_URL            IdPify's address (default http://localhost:8080)
#   IDP_CLIENT_SECRET  the app client's secret
set -eu

url=${IDP_URL:-http://localhost:8080}
issuer=$(curl -sf "$url/.well-known/openid-configuration" | jq -r .issuer)
echo "issuer: $issuer"
[ "$issuer" = "$url" ]

token=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=alice -d password=alice-pass -d scope="openid email" \
  "$url/token" | jq -r .access_token)
email=$(curl -sf -H "Authorization: Bearer $token" "$url/userinfo" | jq -r .email)
echo "userinfo email: $email"
[ "$email" = alice@example.test ]

echo "tests passed"
