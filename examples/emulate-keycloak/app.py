"""An app built against a Keycloak realm, run against IdPify's Keycloak
profile. Python's standard library only: it does what an app's Keycloak
adapter does over HTTP, and checks the answers an app reads.

Needs IDP_CLIENT_SECRET; IDP_PORT if not 8080.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

IDP = "http://localhost:" + os.environ.get("IDP_PORT", "8080")
REALM = IDP + "/realms/shop"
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


jar = CookieJar()
browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def call(url, form=None, auth=True, bearer=None, opener=None):
    """A request; returns (status, headers, body)."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data)
    if auth and bearer is None and opener is None:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{CLIENT}:{SECRET}".encode()).decode())
    if bearer:
        req.add_header("Authorization", "Bearer " + bearer)
    try:
        with (opener or urllib.request.build_opener()).open(req) as res:
            return res.status, res.headers, res.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def jwt_claims(token):
    """The payload of a JWT, unverified, as keycloak-js reads its tokens."""
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


print("1. Realm discovery")
_, _, body = call(REALM + "/.well-known/openid-configuration", auth=False)
disc = json.loads(body)
expect("issuer", disc["issuer"], REALM)
expect("token endpoint", disc["token_endpoint"], REALM + "/protocol/openid-connect/token")

print("2. Sign-in with the code flow and PKCE")
verifier = b64url(secrets.token_bytes(32))
challenge = b64url(hashlib.sha256(verifier.encode()).digest())
state = secrets.token_hex(8)
q = urllib.parse.urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid",
                            "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
status, headers, _ = call(disc["authorization_endpoint"] + "?" + q, opener=browser)
_, _, page = call(IDP + headers["Location"], opener=browser)
flow = re.search(r'name="flow" value="([^"]+)"', page).group(1)
status, headers, _ = call(IDP + "/login", {"flow": flow, "username": "alice", "password": "alice-pass"}, opener=browser)
status, headers, _ = call(IDP + headers["Location"], opener=browser)
callback = urllib.parse.urlparse(headers["Location"])
params = urllib.parse.parse_qs(callback.query)
expect("callback state", params["state"][0], state)
expect("callback iss", params["iss"][0], REALM)
print("   session_state:", params["session_state"][0])

print("3. Tokens")
_, _, body = call(disc["token_endpoint"], {"grant_type": "authorization_code", "code": params["code"][0],
                                           "redirect_uri": REDIRECT, "code_verifier": verifier})
tokens = json.loads(body)
expect("session_state", tokens["session_state"], params["session_state"][0])
expect("refresh_expires_in", tokens["refresh_expires_in"], 1800)
at = jwt_claims(tokens["access_token"])
expect("access token azp", at["azp"], CLIENT)
expect("access token aud", at["aud"], ["orders", "account"])
# What an app's role check reads: a realm role and a client role.
if "staff" not in at["realm_access"]["roles"]:
    fail("no realm role staff")
print("   realm role staff: yes")
expect("client roles of orders", at["resource_access"]["orders"]["roles"], ["reader"])
idt = jwt_claims(tokens["id_token"])
expect("ID token typ", idt["typ"], "ID")
expect("ID token preferred_username", idt["preferred_username"], "alice")
rt = jwt_claims(tokens["refresh_token"])
expect("refresh token typ", rt["typ"], "Refresh")
# keycloak-js decides from the refresh token's exp whether it can still refresh.
print("   refresh token expires in", rt["exp"] - int(time.time()), "s")

print("4. Userinfo and introspection")
_, _, body = call(disc["userinfo_endpoint"], bearer=tokens["access_token"])
expect("userinfo email", json.loads(body)["email"], "alice@example.test")
_, _, body = call(disc["introspection_endpoint"], {"token": tokens["access_token"]})
expect("introspection username", json.loads(body)["username"], "alice")
status, headers, body = call(disc["userinfo_endpoint"], bearer="not-a-token")
expect("userinfo with a bad token", (status, headers["WWW-Authenticate"], body),
       (401, 'Bearer realm="shop", error="invalid_token", error_description="Token verification failed"', ""))

print("5. Refresh")
_, _, body = call(disc["token_endpoint"], {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
refreshed = json.loads(body)
if "access_token" not in refreshed or refreshed["refresh_token"] == tokens["refresh_token"]:
    fail("no new tokens from the refresh")
print("   new access and refresh tokens")

print("6. Server-side sign-out")
status, _, _ = call(disc["end_session_endpoint"], {"refresh_token": refreshed["refresh_token"]})
expect("sign-out status", status, 204)
status, _, body = call(disc["token_endpoint"], {"grant_type": "refresh_token", "refresh_token": refreshed["refresh_token"]})
expect("refresh after sign-out", (status, json.loads(body)["error_description"]), (400, "Invalid refresh token"))

print("7. SAML descriptor")
_, _, body = call(REALM + "/protocol/saml/descriptor", auth=False)
expect("SAML entity ID", re.search(r'entityID="([^"]+)"', body).group(1), REALM)

print("emulate-keycloak: ok")
