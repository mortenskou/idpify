#!/bin/sh
# CIBA in poll and ping mode: the app names the user at /bc-authorize, polls
# (authorization_pending, slow_down), the user's answer comes through the
# test API, and the poll gets the tokens. A ping client is told at its
# notification endpoint (receiver/, a small Go program) instead.
# requires: curl jq go
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
IDPIFY_BIN=${IDPIFY_BIN:-idpify}
IDP_PORT=${IDP_PORT:-8080}
IDP=http://localhost:$IDP_PORT
RECEIVER_PORT=${RECEIVER_PORT:-3000}
export IDP_PORT RECEIVER_PORT

# Test values for the configuration's ${NAME} settings.
set -a
. "$here/example.env"
set +a

work=$(mktemp -d)
pid=
receiver_pid=
cleanup() {
  status=$?
  for p in $receiver_pid $pid; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    for f in idpify.log receiver.log; do
      [ -f "$work/$f" ] && { echo "--- $f"; cat "$work/$f"; }
    done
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

go build -o "$work/receiver" "$here/receiver/main.go"
"$work/receiver" -listen "127.0.0.1:$RECEIVER_PORT" >"$work/receiver.log" 2>&1 &
receiver_pid=$!
i=0
until curl -s -o /dev/null "http://localhost:$RECEIVER_PORT/"; do
  kill -0 "$receiver_pid" 2>/dev/null || fail "the receiver stopped"
  i=$((i + 1))
  [ "$i" -le 100 ] || fail "the receiver did not answer"
  sleep 0.1
done

test_api="Authorization: Bearer $IDP_TEST_API_KEY"
# Answers a request as alice would on her account page, through the test API.
approve() {
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "$test_api" -H "Content-Type: application/json" \
    -d "{\"auth_req_id\": \"$1\"}" "$IDP/test/ciba/approve")
  [ "$code" = 204 ] || fail "/test/ciba/approve answered $code"
}
poll() {
  curl -s -u "$1" -d grant_type=urn:openid:params:grant-type:ciba \
    --data-urlencode "auth_req_id=$2" "$IDP/token"
}

echo "Poll mode"
resp=$(curl -sf -u "bank:$IDP_BANK_SECRET" -d scope="openid profile offline_access" \
  -d login_hint=alice -d binding_message="Order 4711" "$IDP/bc-authorize")
id=$(printf '%s' "$resp" | jq -r .auth_req_id)
interval=$(printf '%s' "$resp" | jq -r .interval)
echo "  /bc-authorize: expires_in $(printf '%s' "$resp" | jq -r .expires_in), interval $interval"
err=$(poll "bank:$IDP_BANK_SECRET" "$id" | jq -r .error)
echo "  first poll: $err"
[ "$err" = authorization_pending ] || fail "want authorization_pending, got $err"
err=$(poll "bank:$IDP_BANK_SECRET" "$id" | jq -r .error)
echo "  poll again at once: $err"
[ "$err" = slow_down ] || fail "want slow_down, got $err"
interval=$((interval + 5))

# What alice sees under Sign-in requests: the app and the binding message.
waiting=$(curl -sf -H "$test_api" "$IDP/test/ciba?username=alice")
[ "$(printf '%s' "$waiting" | jq -r '.[0].binding_message')" = "Order 4711" ] || fail "alice has no request"
echo "  alice's request: $(printf '%s' "$waiting" | jq -c '.[0] | {client_id, binding_message}'), Allow"
approve "$id"

echo "  waiting $interval seconds"
sleep "$interval"
resp=$(poll "bank:$IDP_BANK_SECRET" "$id")
[ "$(printf '%s' "$resp" | jq -r '.id_token // empty')" != "" ] || fail "no tokens after Allow: $resp"
echo "  poll after Allow: $(printf '%s' "$resp" | jq -c '{token_type, scope, has_refresh_token: (.refresh_token != null)}')"

echo "Ping mode"
resp=$(curl -sf -u "pingbank:$IDP_PINGBANK_SECRET" -d scope=openid -d login_hint=alice \
  -d client_notification_token=test-only-notification-token "$IDP/bc-authorize")
id=$(printf '%s' "$resp" | jq -r .auth_req_id)
approve "$id"
# The ping is sent before the approval is answered, so it is here already.
ping=$(tail -n 1 "$work/receiver.log")
echo "  ping received: $ping"
[ "$(printf '%s' "$ping" | jq -r .auth_req_id)" = "$id" ] || fail "no ping for the request"
[ "$(printf '%s' "$ping" | jq -r .bearer)" = test-only-notification-token ] || fail "the ping did not carry the client_notification_token"
# After the ping, one poll gets the tokens.
resp=$(poll "pingbank:$IDP_PINGBANK_SECRET" "$id")
[ "$(printf '%s' "$resp" | jq -r '.id_token // empty')" != "" ] || fail "no tokens after the ping: $resp"
echo "  poll after the ping: tokens"

echo "oidc-ciba: ok"
