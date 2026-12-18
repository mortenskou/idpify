#!/bin/sh
# Downloads the IdPify release for this system, checks it against the
# release's SHA256SUMS, starts it with config.json and checks that it is up.
# With IDPIFY_BIN set to a binary, the download is skipped.
# requires: curl jq
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_VERSION=1.3.0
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

if [ -z "${IDPIFY_BIN:-}" ]; then
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "no release archive for $(uname -s) in this script; download it by hand" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "no release archive for $(uname -m)" ;;
  esac
  name=idpify_${IDPIFY_VERSION}_${os}_${arch}
  base=https://github.com/mortenskou/idpify/releases/download/v$IDPIFY_VERSION
  (
    cd "$work"
    curl -fsSLO "$base/$name.tar.gz"
    curl -fsSLO "$base/SHA256SUMS"
    # Check the archive before unpacking it. --ignore-missing: SHA256SUMS
    # lists every archive of the release, and only one is here.
    if command -v sha256sum >/dev/null; then
      sha256sum -c --ignore-missing SHA256SUMS
    else
      shasum -a 256 -c --ignore-missing SHA256SUMS
    fi
    tar -xzf "$name.tar.gz"
  )
  IDPIFY_BIN=$work/$name/idpify
fi
"$IDPIFY_BIN" -version

# Start IdPify and wait for /healthz, for at most 10 seconds.
(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

[ "$(curl -sf "$IDP/healthz")" = ok ] || fail "/healthz did not answer ok"
issuer=$(curl -sf "$IDP/.well-known/openid-configuration" | jq -r .issuer)
[ "$issuer" = "$IDP" ] || fail "discovery names the issuer $issuer, want $IDP"
echo "issuer: $issuer"
# Without a session, the admin UI sends the browser to the sign-in page.
code=$(curl -s -o /dev/null -w '%{http_code}' "$IDP/admin")
[ "$code" = 303 ] || fail "/admin answered $code, want 303 (to the sign-in page)"
echo "admin UI: $IDP/admin"

echo "run-binary: ok"
