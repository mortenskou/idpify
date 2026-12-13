#!/bin/sh
# Signs in to the app through oauth2-proxy as a browser would: the app
# sends the browser to IdPify, alice signs in, IdPify sends the browser
# back, and the app gets alice's e-mail address from the proxy.
#   APP_URL  the app (default http://app.localtest.me:4180)
set -eu

app=${APP_URL:-http://app.localtest.me:4180}
jar=$(mktemp)
form=$(mktemp)
trap 'rm -f "$jar" "$form"' EXIT

# The app redirects to IdPify's sign-in page; the form carries a flow ID
# (the page's cancel form carries it too, so take the first).
login=$(curl -sfL -c "$jar" -b "$jar" -o "$form" -w '%{url_effective}' "$app/")
flow=$(sed -n 's/.*name="flow" value="\([^"]*\)".*/\1/p' "$form" | head -n 1)
if [ -z "$flow" ]; then
  echo "FAIL: the app did not lead to IdPify's sign-in form" >&2
  exit 1
fi
echo "sign-in page: $login"

# Sign in. curl follows the redirects back to the app, as a browser would.
page=$(curl -sfL -c "$jar" -b "$jar" --data-urlencode "flow=$flow" \
  --data-urlencode username=alice --data-urlencode password=alice-pass "$login")
printf '%s\n' "$page" | grep -i '^X-Forwarded-'
if ! printf '%s\n' "$page" | grep -qi '^X-Forwarded-Email: alice@example.test'; then
  echo "FAIL: the app did not get alice's e-mail address" >&2
  exit 1
fi
echo "signed in to the app as alice"
