#!/bin/sh
# Asks the API under test with an access token from each client: 200 for
# the correct client, 401 for every fault. Exits with 1 when the API
# accepts a broken token (or refuses the good one).
#   API_URL           the API endpoint (default http://localhost:4000/orders)
#   IDP_TEST_API_KEY  the test API key; IDP_PORT if IdPify is not on 8080
set -eu

IDP=http://localhost:${IDP_PORT:-8080}
api=${API_URL:-http://localhost:4000/orders}
auth="Authorization: Bearer $IDP_TEST_API_KEY"

failed=0
for client in app app-expired app-wrong-audience app-wrong-issuer app-bad-signature \
  app-unknown-kid app-alg-none app-alg-hs256 app-wrong-alg; do
  # A token for the orders API without a browser.
  token=$(curl -sf -H "$auth" -H "Content-Type: application/json" \
    -d "{\"client_id\": \"$client\", \"username\": \"alice\", \"scope\": \"api://orders/read\"}" \
    "$IDP/test/token" | jq -r .access_token)
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "$api")
  want=401
  [ "$client" = app ] && want=200
  if [ "$code" = "$want" ]; then
    if [ "$want" = 200 ]; then
      echo "$client: $code (accepted)"
    else
      echo "$client: $code (refused, as it must be)"
    fi
  else
    if [ "$want" = 200 ]; then
      echo "$client: $code (refused: the API must accept a correct token)"
    else
      echo "$client: $code (accepted: the API must refuse it)"
    fi
    failed=1
  fi
done
exit "$failed"
