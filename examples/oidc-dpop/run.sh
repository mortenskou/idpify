#!/bin/sh
# Builds the DPoP client and runs it against IdPify: a bound token,
# userinfo with a proof, and the proofs and uses that must be refused.
# requires: curl go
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


(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

go build -o "$work/client" "$here/client/main.go"
"$work/client" -issuer "$IDP" -client app

# The client requires DPoP: a token request without a proof is refused.
out=$(curl -s -w ' %{http_code}' -u "app:$IDP_CLIENT_SECRET" -d grant_type=password \
  -d username=alice -d password=alice-pass -d scope=openid "$IDP/token")
echo "token request without a proof: $out"
case $out in
  *'"invalid_dpop_proof"'*' 400') ;;
  *) fail "want 400 invalid_dpop_proof" ;;
esac

echo "oidc-dpop: ok"
