#!/bin/sh
# Mutual TLS (RFC 8705) with openssl and curl: a client certificate from a
# test CA, a certificate-bound token, userinfo with and without the
# certificate, a self-signed client registered with its certificate, and
# the certificates that must be refused.
# requires: curl jq openssl
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=https://localhost:$IDP_PORT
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

cd "$work"

# A test CA, and a certificate it issues to the client svc. openssl's
# /O=Example/CN=svc is CN=svc,O=Example in RFC 4514 order, as the
# configuration names it.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout ca.key -out client-ca.pem -subj "/CN=Example test CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout svc.key -out svc.csr -subj "/O=Example/CN=svc" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' >svc.ext
openssl x509 -req -in svc.csr -CA client-ca.pem -CAkey ca.key -CAcreateserial -days 1 \
  -extfile svc.ext -out svc.pem 2>/dev/null
# A self-signed certificate, for the client registered below.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout dev.key -out dev.pem -subj "/CN=dev" 2>/dev/null

b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
# x5t#S256: the base64url SHA-256 of the certificate's DER bytes.
thumbprint() { openssl x509 -in "$1" -outform DER | openssl dgst -sha256 -binary | b64url; }
claims() { printf '%s' "$1" | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | . + ("=" * ((4 - length % 4) % 4)) | @base64d | fromjson'; }

cert=$work/data/tls_cert.pem
"$IDPIFY_BIN" -config "$here/config.json" >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until [ -f "$cert" ] && curl -sf --cacert "$cert" "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

disc=$(curl -sf --cacert "$cert" "$IDP/.well-known/openid-configuration")
echo "discovery: $(printf '%s' "$disc" | jq -c '{token_endpoint_auth_methods_supported, tls_client_certificate_bound_access_tokens}')"
printf '%s' "$disc" | jq -e '.token_endpoint_auth_methods_supported | index("tls_client_auth")' >/dev/null ||
  fail "discovery does not list tls_client_auth"

# tls_client_auth: the certificate is the credential, and the token is
# bound to it.
token() { curl -s --cacert "$cert" "$@" "$IDP/token"; }
out=$(token --cert svc.pem --key svc.key -d grant_type=password -d client_id=svc \
  -d username=alice -d password=alice-pass -d scope=openid)
access=$(printf '%s' "$out" | jq -r .access_token)
[ -n "$access" ] && [ "$access" != null ] || fail "no token for svc: $out"
bound=$(claims "$access" | jq -r '.cnf["x5t#S256"]')
want=$(thumbprint svc.pem)
[ "$bound" = "$want" ] || fail "cnf.x5t#S256 is $bound, want $want"
echo "svc's token: cnf.x5t#S256 $bound (the certificate's SHA-256)"

# Userinfo takes the bound token only over a connection with the same
# certificate.
userinfo() { curl -s -o /dev/null -w '%{http_code}' --cacert "$cert" -H "Authorization: Bearer $access" "$@" "$IDP/userinfo"; }
st=$(userinfo --cert svc.pem --key svc.key)
[ "$st" = 200 ] || fail "userinfo with the certificate: $st"
st=$(userinfo)
[ "$st" = 401 ] || fail "userinfo without the certificate: $st, want 401"
echo "userinfo: 200 with svc's certificate, 401 without it"

# Refused: no certificate, and a certificate the CA did not issue.
for args in "" "--cert dev.pem --key dev.key"; do
  # shellcheck disable=SC2086
  err=$(token $args -d grant_type=client_credentials -d client_id=svc | jq -r .error)
  [ "$err" = invalid_client ] || fail "svc with '${args:-no certificate}': $err, want invalid_client"
done
echo "svc without a certificate, and with another one: invalid_client"

# self_signed_tls_client_auth: register the certificate in the x5c of the
# client's key; no CA is involved.
x=$(openssl pkey -in dev.key -pubout -outform DER | tail -c 64 | head -c 32 | b64url)
y=$(openssl pkey -in dev.key -pubout -outform DER | tail -c 32 | b64url)
x5c=$(openssl x509 -in dev.pem -outform DER | base64 | tr -d '\n')
reg=$(jq -n --arg x "$x" --arg y "$y" --arg c "$x5c" '{
  client_name: "dev", redirect_uris: ["https://localhost:3000/callback"], grant_types: ["client_credentials"],
  token_endpoint_auth_method: "self_signed_tls_client_auth",
  jwks: {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, x5c: [$c]}]}}' |
  curl -s --cacert "$cert" -H "Authorization: Bearer $IDP_REGISTRATION_TOKEN" -H 'Content-Type: application/json' -d @- "$IDP/register")
dev=$(printf '%s' "$reg" | jq -r .client_id)
[ -n "$dev" ] && [ "$dev" != null ] || fail "registration: $reg"
out=$(token --cert dev.pem --key dev.key -d grant_type=client_credentials -d "client_id=$dev")
printf '%s' "$out" | jq -e .access_token >/dev/null || fail "no token for the self-signed client: $out"
err=$(token --cert svc.pem --key svc.key -d grant_type=client_credentials -d "client_id=$dev" | jq -r .error)
[ "$err" = invalid_client ] || fail "the self-signed client with svc's certificate: $err, want invalid_client"
echo "self-signed client $dev: a token with its registered certificate, invalid_client with another"

echo "oidc-mtls: ok"
