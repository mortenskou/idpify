"""An app built for AD FS, run against IdPify's AD FS profile. Python's
standard library only: it does what an app's MSAL or OIDC library does over
HTTP, and checks the answers an app reads.

Needs IDP_CLIENT_SECRET; IDP_PORT if not 8080.
"""
import base64
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

IDP = "http://localhost:" + os.environ.get("IDP_PORT", "8080")
AUTHORITY = IDP + "/adfs"
CLIENT, SECRET = "web", os.environ["IDP_CLIENT_SECRET"]
REDIRECT = "http://localhost:3000/callback"


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def expect(what, got, want):
    if got != want:
        fail(f"{what} is {got!r}, want {want!r}")
    print(f"   {what}: {got}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()), NoRedirect)


def call(url, form=None, opener=None, basic=True, bearer=None, secret=SECRET):
    """A request; returns (status, headers, body)."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data)
    if basic and opener is None and form is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{CLIENT}:{secret}".encode()).decode())
    if bearer:
        req.add_header("Authorization", "Bearer " + bearer)
    try:
        with (opener or urllib.request.build_opener()).open(req) as res:
            return res.status, res.headers, res.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def jwt_claims(token):
    """The payload of a JWT, unverified."""
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def sign_in(authorize, extra):
    """The code flow; returns the code."""
    state = secrets.token_hex(8)
    q = dict({"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code",
              "state": state, "nonce": secrets.token_hex(8)}, **extra)
    status, headers, _ = call(authorize + "?" + urllib.parse.urlencode(q), opener=browser)
    if "/login" in headers["Location"]:
        _, _, page = call(IDP + headers["Location"], opener=browser)
        flow = re.search(r'name="flow" value="([^"]+)"', page).group(1)
        status, headers, _ = call(IDP + "/login", {"flow": flow, "username": "alice", "password": "alice-pass"}, opener=browser)
    while headers["Location"].startswith("/"):
        status, headers, _ = call(IDP + headers["Location"], opener=browser)
    params = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)
    expect("callback state", params["state"][0], state)
    return params["code"][0]


def token(form):
    status, _, body = call(disc["token_endpoint"], form)
    return status, json.loads(body)


print("1. Discovery")
_, _, body = call(AUTHORITY + "/.well-known/openid-configuration")
disc = json.loads(body)
expect("issuer", disc["issuer"], AUTHORITY)
expect("access_token_issuer", disc["access_token_issuer"], "http://localhost/adfs/services/trust")
expect("token endpoint", disc["token_endpoint"], AUTHORITY + "/oauth2/token/")

print("2. Sign-in, for userinfo")
code = sign_in(disc["authorization_endpoint"], {"scope": "openid offline_access"})
status, tokens = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT})
expect("status", status, 200)
idt, at = jwt_claims(tokens["id_token"]), jwt_claims(tokens["access_token"])
expect("ID token iss", idt["iss"], AUTHORITY)
expect("upn", idt["upn"], "alice@example.com")
expect("unique_name", idt["unique_name"], "EXAMPLE\\alice")
expect("access token iss", at["iss"], disc["access_token_issuer"])
expect("access token aud", at["aud"], "urn:microsoft:userinfo")
expect("group", at["group"], "staff")
expect("resource", tokens["resource"], "urn:microsoft:userinfo")
status, _, body = call(disc["userinfo_endpoint"], bearer=tokens["access_token"])
expect("userinfo", json.loads(body), {"sub": idt["sub"]})

print("3. A refresh for the API (multi-resource refresh token)")
status, api = token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "resource": "tasks-api"})
expect("status", status, 200)
expect("API access token aud", jwt_claims(api["access_token"])["aud"], "tasks-api")
expect("API access token scp", jwt_claims(api["access_token"])["scp"], "tasks.read")
status, _, body = call(disc["userinfo_endpoint"], bearer=api["access_token"])
expect("userinfo with the API token", (status, json.loads(body)["error_description"][:10]), (401, "MSIS9921: "))

print("4. A wrong client secret")
status, _, body = call(disc["token_endpoint"], {"grant_type": "client_credentials"}, secret="wrong")
expect("refusal", (status, json.loads(body)["error_description"][:10]), (401, "MSIS9622: "))
print("5. Sign-out to the redirect URI")
status, headers, _ = call(disc["end_session_endpoint"] + "?" + urllib.parse.urlencode(
    {"post_logout_redirect_uri": REDIRECT, "id_token_hint": tokens["id_token"]}), opener=browser)
while headers.get("Location", "").startswith("/"):
    status, headers, _ = call(IDP + headers["Location"], opener=browser)
expect("redirected to", headers.get("Location"), REDIRECT)

print("emulate-adfs: ok")
