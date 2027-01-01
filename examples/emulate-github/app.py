"""An app with "Sign in with GitHub", run against IdPify's GitHub profile.
Python's standard library only: it does what an app's GitHub OAuth library
does over HTTP, with the GitHub Enterprise Server URLs pointed at IdPify,
and checks the answers an app reads.

Needs IDP_CLIENT_SECRET; IDP_PORT if not 8080.
"""
import base64
import hashlib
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
AUTHORIZE, TOKEN, API = IDP + "/login/oauth/authorize", IDP + "/login/oauth/access_token", IDP + "/api/v3"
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


def call(url, form=None, opener=None, headers=None):
    """A request; returns (status, headers, body)."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with (opener or urllib.request.build_opener()).open(req) as res:
            return res.status, res.headers, res.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def sign_in(extra):
    """The code flow as GitHub has it (no response_type); returns the code."""
    state = secrets.token_hex(8)
    q = dict({"client_id": CLIENT, "redirect_uri": REDIRECT, "state": state, "login": "alice"}, **extra)
    status, headers, _ = call(AUTHORIZE + "?" + urllib.parse.urlencode(q), opener=browser)
    if "/login?" in headers["Location"] or headers["Location"].startswith("/login"):
        _, _, page = call(IDP + headers["Location"], opener=browser)
        flow = re.search(r'name="flow" value="([^"]+)"', page).group(1)
        status, headers, _ = call(IDP + "/login", {"flow": flow, "username": "alice", "password": "alice-pass"}, opener=browser)
    while headers["Location"].startswith("/"):
        status, headers, _ = call(IDP + headers["Location"], opener=browser)
    params = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)
    expect("callback state", params["state"][0], state)
    return params["code"][0]


def api(path, token, scheme="Bearer"):
    status, headers, body = call(API + path, headers={"Authorization": f"{scheme} {token}", "Accept": "application/vnd.github+json"})
    return status, headers, json.loads(body)


print("1. Sign-in with PKCE, and the code redeemed (the default form answer)")
verifier = secrets.token_urlsafe(32)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
code = sign_in({"scope": "read:user user:email", "code_challenge": challenge, "code_challenge_method": "S256"})
status, headers, body = call(TOKEN, {"client_id": CLIENT, "client_secret": SECRET, "code": code,
                                     "redirect_uri": REDIRECT, "code_verifier": verifier})
expect("status", status, 200)
expect("content type", headers["Content-Type"].split(";")[0], "application/x-www-form-urlencoded")
tokens = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
expect("token prefix", tokens["access_token"][:4], "gho_")
expect("token_type", tokens["token_type"], "bearer")
expect("scope", tokens["scope"], "read:user,user:email")
expect("expires_in", tokens["expires_in"], "28800")

print("2. The user, from the REST API")
status, headers, user = api("/user", tokens["access_token"], scheme="token")
expect("status", status, 200)
expect("login", user["login"], "alice")
expect("id is a number", isinstance(user["id"], int), True)
expect("X-OAuth-Scopes", headers["X-OAuth-Scopes"], "read:user, user:email")
status, _, emails = api("/user/emails", tokens["access_token"])
expect("primary email", [e["email"] for e in emails if e["primary"] and e["verified"]], ["alice@example.com"])

print("3. A refresh (JSON answer): a new pair, the old access token ended")
status, _, body = call(TOKEN, {"client_id": CLIENT, "client_secret": SECRET, "grant_type": "refresh_token",
                               "refresh_token": tokens["refresh_token"]}, headers={"Accept": "application/json"})
fresh = json.loads(body)
expect("new token prefix", fresh["access_token"][:4], "gho_")
expect("old access token", api("/user", tokens["access_token"])[0], 401)
expect("new access token", api("/user", fresh["access_token"])[0], 200)

print("4. Errors come with status 200")
status, _, body = call(TOKEN, {"client_id": CLIENT, "client_secret": SECRET, "code": code,
                               "redirect_uri": REDIRECT}, headers={"Accept": "application/json"})
expect("used code", (status, json.loads(body)["error"]), (200, "bad_verification_code"))
status, _, body = call(TOKEN, {"client_id": CLIENT, "client_secret": "wrong", "code": "x"}, headers={"Accept": "application/json"})
expect("wrong secret", (status, json.loads(body)["error"]), (200, "incorrect_client_credentials"))
status, _, body = api("/user", "gho_notarealtoken")
expect("unknown token", (status, body["message"]), (401, "Bad credentials"))

print("emulate-github: ok")
