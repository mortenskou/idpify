"""An app built for Azure AD B2C, run against IdPify's B2C profile.
Python's standard library only: it does what an app's MSAL or OIDC library
does over HTTP, and checks the answers an app reads.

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
TENANT, TENANT_ID = "contosob2c.onmicrosoft.com", "8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab"
POLICY = "B2C_1_signupsignin1"
AUTHORITY = f"{IDP}/{TENANT}/{POLICY}"
CLIENT, SECRET = "web", os.environ["IDP_CLIENT_SECRET"]
REDIRECT = "http://localhost:3000/callback"
API_SCOPE = f"https://{TENANT}/tasks-api/tasks.read"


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


jar = CookieJar()
browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def call(url, form=None, auth=True, opener=None):
    """A request; returns (status, headers, body)."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data)
    if auth and opener is None and form is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{CLIENT}:{SECRET}".encode()).decode())
    try:
        with (opener or urllib.request.build_opener()).open(req) as res:
            return res.status, res.headers, res.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def jwt_claims(token):
    """The payload of a JWT, unverified."""
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def sign_in(authorize, scope, signed_in=False):
    """The code flow at an authorization URL; returns the code."""
    state = secrets.token_hex(8)
    q = urllib.parse.urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code",
                                "scope": scope, "state": state, "nonce": secrets.token_hex(8)})
    sep = "&" if "?" in authorize else "?"
    status, headers, _ = call(authorize + sep + q, opener=browser)
    if not signed_in:
        _, _, page = call(IDP + headers["Location"], opener=browser)
        flow = re.search(r'name="flow" value="([^"]+)"', page).group(1)
        status, headers, _ = call(IDP + "/login", {"flow": flow, "username": "alice", "password": "alice-pass"}, opener=browser)
    while headers["Location"].startswith("/"):
        status, headers, _ = call(IDP + headers["Location"], opener=browser)
    params = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)
    expect("callback state", params["state"][0], state)
    return params["code"][0]


def token(url, form):
    status, _, body = call(url, form)
    return status, json.loads(body)


print("1. Discovery of the policy")
_, _, body = call(AUTHORITY + "/v2.0/.well-known/openid-configuration")
disc = json.loads(body)
expect("issuer", disc["issuer"], f"{IDP}/{TENANT_ID}/v2.0/")
expect("token endpoint", disc["token_endpoint"], AUTHORITY + "/oauth2/v2.0/token")

print("2. Sign-in through the user flow")
code = sign_in(disc["authorization_endpoint"], "openid offline_access")
status, tokens = token(disc["token_endpoint"], {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT})
expect("status", status, 200)
idt = jwt_claims(tokens["id_token"])
expect("tfp", idt["tfp"], POLICY)
expect("ver", idt["ver"], "1.0")
expect("emails", idt["emails"], ["alice@example.test"])
expect("given_name and family_name", (idt["given_name"], idt["family_name"]), ("Alice", "Example"))
expect("sub is the oid", idt["sub"], idt["oid"])
for k in ("not_before", "expires_on", "id_token_expires_in", "refresh_token_expires_in"):
    if k not in tokens:
        fail("token response lacks " + k)
print("   token response has not_before, expires_on, id_token_expires_in, refresh_token_expires_in")

print("3. An API scope, with the policy in p as MSAL sends it")
code = sign_in(f"{IDP}/{TENANT}/oauth2/v2.0/authorize?p={POLICY.lower()}", "openid " + API_SCOPE, signed_in=True)
status, api = token(f"{IDP}/{TENANT}/oauth2/v2.0/token?p={POLICY}", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT})
at = jwt_claims(api["access_token"])
expect("access token aud", at["aud"], "tasks-api")
expect("access token scp", at["scp"], "tasks.read")

print("4. A refresh at the policy, and at another policy")
status, refreshed = token(disc["token_endpoint"], {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
expect("refresh", status, 200)
status, body = token(f"{IDP}/{TENANT}/B2C_1A_signin/oauth2/v2.0/token",
                     {"grant_type": "refresh_token", "refresh_token": refreshed["refresh_token"]})
expect("at another policy", (status, body["error"], body["error_description"][:13]), (400, "invalid_grant", "AADB2C90088: "))

print("5. A grant B2C does not offer")
status, body = token(disc["token_endpoint"], {"grant_type": "password", "username": "alice", "password": "alice-pass"})
expect("password grant", (status, body["error"], body["error_description"][:13]), (400, "unsupported_grant_type", "AADB2C90086: "))

print("6. Sign-out")
status, headers, _ = call(disc["end_session_endpoint"] + "?" + urllib.parse.urlencode(
    {"post_logout_redirect_uri": "http://localhost:3000/", "client_id": CLIENT}), opener=browser)
while headers.get("Location", "").startswith("/"):
    status, headers, _ = call(IDP + headers["Location"], opener=browser)
expect("redirected to", headers.get("Location"), "http://localhost:3000/")

print("emulate-b2c: ok")
