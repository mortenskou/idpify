#!/bin/sh
# The device flow: a command-line tool asks for a code, polls the token
# endpoint (authorization_pending, then slow_down when it polls too fast),
# the user enters the code at /device, signs in and allows it (scripted
# here with curl), and the next poll gets the tokens.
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

(cd "$work" && exec "$IDPIFY_BIN" -config "$here/config.json") >"$work/idpify.log" 2>&1 &
pid=$!
i=0
until curl -sf "$IDP/healthz" >/dev/null 2>&1; do
  kill -0 "$pid" 2>/dev/null || fail "IdPify stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "IdPify did not answer /healthz"
  sleep 0.1
done

# The Location header of a response, and a hidden form field.
location() { sed -n 's/^[Ll]ocation: *//p' | tr -d '\r'; }
# The first field of that name (a sign-in page holds the attempt in its form and its cancel form).
field() { sed -n "s/.*name=\"$1\" value=\"\\([^\"]*\\)\".*/\\1/p" "$2" | head -n 1; }

# 1. The device asks for a code and shows the user where to enter it.
resp=$(curl -sf -d client_id=cli -d scope="openid profile offline_access" "$IDP/device_authorization")
device_code=$(printf '%s' "$resp" | jq -r .device_code)
user_code=$(printf '%s' "$resp" | jq -r .user_code)
interval=$(printf '%s' "$resp" | jq -r .interval)
echo "device: $(printf '%s' "$resp" | jq -r .message)"

poll() {
  curl -s -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=cli \
    --data-urlencode "device_code=$device_code" "$IDP/token"
}

# 2. The device polls before the user has answered, then once too soon.
err=$(poll | jq -r .error)
echo "first poll: $err"
[ "$err" = authorization_pending ] || fail "want authorization_pending, got $err"
err=$(poll | jq -r .error)
echo "poll again at once: $err"
[ "$err" = slow_down ] || fail "want slow_down, got $err"
# Each slow_down adds 5 seconds to the interval this device must keep.
interval=$((interval + 5))

# 3. The user opens /device, enters the code, signs in and allows it.
jar=$work/jar
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - --data-urlencode "user_code=$user_code" "$IDP/device" | location)
curl -sf -c "$jar" -b "$jar" -o "$work/page" "$IDP$next"
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - --data-urlencode "flow=$(field flow "$work/page")" \
  --data-urlencode username=alice --data-urlencode password=alice-pass "$IDP/login" | location)
next=$(curl -s -c "$jar" -b "$jar" -o /dev/null -D - "$IDP$next" | location)
curl -sf -c "$jar" -b "$jar" -o "$work/page" "$IDP$next"
grep -q "$user_code" "$work/page" || fail "the confirmation page does not show the code"
curl -sf -c "$jar" -b "$jar" -o "$work/page" --data-urlencode "csrf=$(field csrf "$work/page")" \
  --data-urlencode "req=$(field req "$work/page")" -d decision=allow "$IDP/device/confirm"
echo "user: entered $user_code at $IDP/device, signed in as alice and chose Allow"

# 4. The device waits its interval and polls again.
echo "device: waiting $interval seconds"
sleep "$interval"
resp=$(poll)
[ "$(printf '%s' "$resp" | jq -r '.access_token // empty')" != "" ] || fail "no tokens after Allow: $resp"
echo "poll after Allow: $(printf '%s' "$resp" | jq -c '{token_type, scope, has_refresh_token: (.refresh_token != null)}')"
err=$(poll | jq -r .error)
echo "the device code again: $err"
[ "$err" = invalid_grant ] || fail "a used device code got $err, want invalid_grant"

echo "oidc-device-flow: ok"
