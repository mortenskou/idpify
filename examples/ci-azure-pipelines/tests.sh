#!/bin/sh
# Example tests against the Entra ID profile: replace them with your own.
#   IDP_URL            IdPify's address (default http://localhost:8080)
#   IDP_TENANT_ID      the tenant ID in the configuration
#   IDP_CLIENT_SECRET  the clients' secret
set -eu

url=${IDP_URL:-http://localhost:8080}
tenant=${IDP_TENANT_ID:-6f1c2e4a-0b9d-4c3e-8a7f-123456789abc}
authority=$url/$tenant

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

# The tenant's discovery document, as MSAL and Microsoft.Identity.Web read it.
issuer=$(curl -sf "$authority/v2.0/.well-known/openid-configuration" | jq -r .issuer)
echo "issuer: $issuer"
[ "$issuer" = "$authority/v2.0" ] || fail "issuer is not $authority/v2.0"

# An app-only token for the API, at the tenant's token endpoint.
at=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope=api://orders-api/.default "$authority/oauth2/v2.0/token" | jq -r .access_token)
c=$(claims "$at")
printf '%s' "$c" | jq -c '{aud, tid, idtyp, ver}'
[ "$(printf '%s' "$c" | jq -r .tid)" = "$tenant" ] || fail "tid is not the tenant"
[ "$(printf '%s' "$c" | jq -r .idtyp)" = app ] || fail "idtyp is not app"

# A user's ID token: oid, tid and the app role.
idt=$(curl -sf -u "app:$IDP_CLIENT_SECRET" -d grant_type=password -d username=alice \
  -d password=alice-pass -d scope="openid profile" "$authority/oauth2/v2.0/token" | jq -r .id_token)
c=$(claims "$idt")
printf '%s' "$c" | jq -c '{oid, tid, roles}'
[ "$(printf '%s' "$c" | jq -r .oid)" = 2b0c6a4e-1f3d-4e5a-9b8c-7d6e5f4a3b2c ] || fail "oid is not alice's ID"

echo "tests passed"
