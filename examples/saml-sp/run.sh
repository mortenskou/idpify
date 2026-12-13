#!/bin/sh
# A SAML service provider's view of IdPify: the metadata, an IdP-initiated
# sign-in, the decoded SAMLResponse, and an SP-initiated sign-in with an
# AuthnRequest signed with openssl (the SP requires signed requests).
# requires: curl openssl gzip
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
export IDP_PORT
SP=http://localhost:4000
SP_ENTITY=$SP/saml/metadata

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

# The SP's key and certificate, made here and never committed. IdPify reads
# the certificate from SP_CERTIFICATE when it starts.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=example-sp" \
  -keyout "$work/sp.key" -out "$work/sp.crt" 2>/dev/null
SP_CERTIFICATE=$(cat "$work/sp.crt")

(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

location() { sed -n 's/^[Ll]ocation: *//p' | tr -d '\r'; }
urlencode() { sed 's/%/%25/g; s/+/%2B/g; s/\//%2F/g; s/=/%3D/g; s/:/%3A/g; s/#/%23/g'; }
# The SAMLResponse of the auto-submitting form IdPify answers with (the
# page escapes + and = in the value as HTML character references).
saml_response() {
  sed -n 's/.*name="SAMLResponse" value="\([^"]*\)".*/\1/p' | sed 's/&#43;/+/g; s/&#61;/=/g' | base64 -d
}
# The text of the first element with this local name.
element() { tr '\n' ' ' | sed -n "s|.*<[a-z0-9]*:$1[^>]*>\([^<]*\)</[a-z0-9]*:$1>.*|\1|p"; }

echo "1. The IdP metadata"
meta=$(curl -sf "$IDP/saml/metadata")
printf '%s' "$meta" | grep -q "entityID=\"$IDP\"" || fail "the metadata does not name the entity ID $IDP"
printf '%s' "$meta" | grep -q "Location=\"$IDP/saml/sso\"" || fail "the metadata has no SSO URL"
printf '%s' "$meta" | grep -q '<ds:X509Certificate>' || fail "the metadata has no signing certificate"
echo "   entity ID $IDP, SSO $IDP/saml/sso, and the signing certificate"

echo "2. alice signs in; IdP-initiated SSO to the SP"
jar=$work/jar
flow=$(curl -sf -c "$jar" -b "$jar" "$IDP/login" | sed -n 's/.*name="flow" value="\([^"]*\)".*/\1/p' | head -n 1)
curl -sf -c "$jar" -b "$jar" -o /dev/null --data-urlencode "flow=$flow" \
  --data-urlencode username=alice --data-urlencode password=alice-pass "$IDP/login"
sp=$(printf '%s' "$SP_ENTITY" | urlencode)
page=$(curl -sf -c "$jar" -b "$jar" "$IDP/saml/idp-init?sp=$sp&RelayState=%2Fhome")
printf '%s' "$page" | grep -q "action=\"$SP/saml/acs\"" || fail "the form does not post to the SP's ACS"
xml=$(printf '%s' "$page" | saml_response)
printf '%s' "$xml" > "$work/response.xml"
status=$(printf '%s' "$xml" | sed -n 's/.*<samlp:StatusCode Value="\([^"]*\)".*/\1/p')
issuer=$(printf '%s' "$xml" | element Issuer)
nameid=$(printf '%s' "$xml" | element NameID)
audience=$(printf '%s' "$xml" | element Audience)
echo "   status:   $status"
echo "   issuer:   $issuer"
echo "   NameID:   $nameid"
echo "   audience: $audience"
[ "$status" = urn:oasis:names:tc:SAML:2.0:status:Success ] || fail "not a success"
[ "$issuer" = "$IDP" ] || fail "the issuer is not $IDP"
[ "$nameid" = alice-1 ] || fail "the persistent NameID is not alice-1"
[ "$audience" = "$SP_ENTITY" ] || fail "the audience is not the SP's entity ID"
grep -q '<ds:Signature' "$work/response.xml" || fail "the assertion is not signed"

echo "3. SP-initiated SSO with a signed AuthnRequest (HTTP-Redirect binding)"
id=_$(openssl rand -hex 16)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
request="<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"$id\" Version=\"2.0\" IssueInstant=\"$now\" Destination=\"$IDP/saml/sso\" AssertionConsumerServiceURL=\"$SP/saml/acs\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>$SP_ENTITY</saml:Issuer></samlp:AuthnRequest>"
# The Redirect binding wants raw DEFLATE: gzip without its 10-byte header
# and 8-byte trailer.
printf '%s' "$request" | gzip -n -9 >"$work/req.gz"
size=$(wc -c <"$work/req.gz")
dd if="$work/req.gz" of="$work/req.deflate" bs=1 skip=10 count=$((size - 18)) 2>/dev/null
query="SAMLRequest=$(openssl base64 -A <"$work/req.deflate" | urlencode)"
query="$query&RelayState=%2Fhome"
unsigned=$query
# The signature covers the query string as sent, SigAlg included.
query="$query&SigAlg=$(printf '%s' 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' | urlencode)"
signature=$(printf '%s' "$query" | openssl dgst -sha256 -sign "$work/sp.key" | openssl base64 -A | urlencode)
query="$query&Signature=$signature"
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$IDP/saml/sso?$query" | location)
page=$(curl -sf -c "$jar" -b "$jar" "$IDP$next")
xml=$(printf '%s' "$page" | saml_response)
reply=$(printf '%s' "$xml" | sed -n 's/.*<samlp:Response [^>]*InResponseTo="\([^"]*\)".*/\1/p')
echo "   InResponseTo: $reply"
[ "$reply" = "$id" ] || fail "the response does not answer the request $id"

echo "4. The same request unsigned is refused"
code=$(curl -s -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" "$IDP/saml/sso?$unsigned")
echo "   unsigned AuthnRequest: $code"
[ "$code" -ge 400 ] || fail "an unsigned request was accepted ($code)"

echo "saml-sp: ok"
