"""An app that offers Sign in with Apple, run against IdPify's Apple
profile. Python's standard library only, with openssl for the signature:
it signs its client secret as Apple asks (an ES256 JWT), does the web flow
with response_mode form_post, and checks the answers an app reads.

"python3 app.py jwk KEY.pem" prints the key's public half as shell
variables (run.sh uses it). Otherwise needs APPLE_KEY_FILE, APPLE_KEY_ID,
APPLE_KEY_X and APPLE_KEY_Y; IDP_PORT if not 8080.
"""
import base64
import html
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

TEAM, CLIENT = "EXAMPLE123", "com.example.web"
APPLE = "https://appleid.apple.com"
REDIRECT = "http://localhost:3000/callback"


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def der_length(b, i):
    """The DER length at b[i]: (length, index after it)."""
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def raw_signature(der):
    """An ECDSA signature from openssl (DER: SEQUENCE of r and s) as JOSE
    wants it: r and s, 32 bytes each."""
    if der[0] != 0x30:
        raise ValueError("not a DER sequence")
    _, i = der_length(der, 1)
    out = b""
    for _ in range(2):
        if der[i] != 0x02:
            raise ValueError("not a DER integer")
        n, i = der_length(der, i + 1)
        out += der[i:i + n].lstrip(b"\x00").rjust(32, b"\x00")
        i += n
    return out


if len(sys.argv) == 3 and sys.argv[1] == "jwk":
    # The public key's DER ends with the point: 0x04, x, y.
    der = subprocess.run(["openssl", "ec", "-in", sys.argv[2], "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    point = der[-65:]
    print(f"APPLE_KEY_X={b64url(point[1:33])} APPLE_KEY_Y={b64url(point[33:])}")
    sys.exit(0)

IDP = "http://localhost:" + os.environ.get("IDP_PORT", "8080")
KEY_FILE, KEY_ID = os.environ["APPLE_KEY_FILE"], os.environ["APPLE_KEY_ID"]


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def expect(what, got, want):
    if got != want:
        fail(f"{what} is {got!r}, want {want!r}")
    print(f"   {what}: {got}")


def client_secret(aud=APPLE):
    """The client secret: an ES256 JWT the app signs with its key, as in
    Apple's "Creating a client secret"."""
    now = int(time.time())
    header = b64url(json.dumps({"alg": "ES256", "kid": KEY_ID}).encode())
    claims = b64url(json.dumps({"iss": TEAM, "iat": now, "exp": now + 3600, "aud": aud, "sub": CLIENT}).encode())
    signing_input = f"{header}.{claims}".encode()
    der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY_FILE], input=signing_input,
                         check=True, capture_output=True).stdout
    return f"{header}.{claims}.{b64url(raw_signature(der))}"


def jwt_claims(token):
    """The payload of a JWT, unverified."""
    return json.loads(unb64url(token.split(".")[1]))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


jar = CookieJar()
browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def call(url, form=None, opener=None):
    """A request; returns (status, headers, body)."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    try:
        with (opener or urllib.request.build_opener()).open(urllib.request.Request(url, data=data)) as res:
            return res.status, res.headers, res.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def visit(url, form=None):
    """A browser request, following IdPify's own redirects; returns the
    page it ends on."""
    status, headers, body = call(url, form, browser)
    while status in (302, 303) and headers["Location"].startswith("/"):
        status, headers, body = call(IDP + headers["Location"], None, browser)
    if status != 200:
        fail(f"{url}: status {status}")
    return body


def field(name, page):
    m = re.search(r'name="' + re.escape(name) + r'" value="([^"]*)"', page)
    return html.unescape(m.group(1)) if m else None


def token(form, secret=None):
    form = dict(form, client_id=CLIENT, client_secret=secret or client_secret())
    status, _, body = call(disc["token_endpoint"], form)
    return status, json.loads(body) if body else None


def authorize(nonce):
    state = secrets.token_hex(8)
    q = urllib.parse.urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code",
                                "response_mode": "form_post", "scope": "name email", "state": state, "nonce": nonce})
    return state, disc["authorization_endpoint"] + "?" + q


print("1. Discovery")
_, _, body = call(IDP + "/.well-known/openid-configuration")
disc = json.loads(body)
expect("issuer", disc["issuer"], APPLE)
expect("token endpoint", disc["token_endpoint"], IDP + "/auth/token")
expect("scopes", disc["scopes_supported"], ["openid", "email", "name"])

print("2. First sign-in: form_post, name and email, Hide My Email")
nonce = secrets.token_hex(8)
state, url = authorize(nonce)
page = visit(url)
page = visit(IDP + "/login", {"flow": field("flow", page), "username": "alice", "password": "alice-pass"})
if 'name="email_choice"' not in page:
    fail("no email choice page")
page = visit(IDP + "/auth/authorize/email", {"csrf": field("csrf", page), "req": field("req", page), "email_choice": "hide"})
expect("form posts to", re.search(r'action="([^"]+)"', page).group(1), REDIRECT)
expect("state", field("state", page), state)
user = json.loads(field("user", page))
expect("user name", user["name"], {"firstName": "Alice", "lastName": "Example"})
relay = user["email"]
if not relay.endswith("@privaterelay.appleid.com"):
    fail("user email is not a relay address: " + relay)
print("   user email:", relay)

print("3. Tokens, with the client secret JWT")
status, tokens = token({"grant_type": "authorization_code", "code": field("code", page), "redirect_uri": REDIRECT})
expect("status", status, 200)
expect("token_type and expires_in", (tokens["token_type"], tokens["expires_in"]), ("Bearer", 3600))
idt = jwt_claims(tokens["id_token"])
expect("iss", idt["iss"], APPLE)
expect("aud", idt["aud"], CLIENT)
expect("nonce", idt["nonce"], nonce)
if not re.fullmatch(r"\d{6}\.[0-9a-f]{32}\.\d{4}", idt["sub"]):
    fail("sub is not in Apple's form: " + idt["sub"])
print("   sub:", idt["sub"])
expect("email", idt["email"], relay)
expect("is_private_email", idt["is_private_email"], True)
expect("real_user_status", idt["real_user_status"], 2)

print("4. Second sign-in: no user field")
_, url = authorize(secrets.token_hex(8))
page = visit(url)
expect("user field", field("user", page), None)
status, second = token({"grant_type": "authorization_code", "code": field("code", page), "redirect_uri": REDIRECT})
idt2 = jwt_claims(second["id_token"])
expect("same sub", idt2["sub"], idt["sub"])
expect("real_user_status", idt2.get("real_user_status"), None)

print("5. Refresh: a new ID token, the same refresh token")
status, refreshed = token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
expect("status", status, 200)
expect("refresh_token in the answer", "refresh_token" in refreshed, False)
expect("ID token sub", jwt_claims(refreshed["id_token"])["sub"], idt["sub"])

print("6. Apple's errors")
status, body = token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
                     secret=client_secret(aud="https://example.test"))
expect("wrong aud in the client secret", (status, body), (400, {"error": "invalid_client"}))

print("7. Revocation")
status, _, body = call(IDP + "/auth/revoke", {"client_id": CLIENT, "client_secret": client_secret(),
                                             "token": tokens["refresh_token"], "token_type_hint": "refresh_token"})
expect("revoke", (status, body), (200, ""))
status, body = token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
expect("refresh after revocation", (status, body), (400, {"error": "invalid_grant"}))

print("emulate-apple: ok")
