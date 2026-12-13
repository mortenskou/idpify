"""Verifies IdPify's ID tokens with google-auth, as a backend that signs
users in with Google does, and checks that the fault tokens are refused.

IDP_URL is IdPify's address (default http://localhost:8080) and
IDP_TEST_API_KEY its test API key; tokens come from /test/token.
"""
import os
import sys

import requests
import google.oauth2.id_token
from google.auth.transport.requests import Request

IDP = os.environ.get("IDP_URL", "http://localhost:8080")
API_KEY = os.environ["IDP_TEST_API_KEY"]
HOSTED_DOMAIN = "example.test"

# verify_oauth2_token has no URL parameter: point the module at IdPify's
# PEM certificates (it is read on every call). Never do this in production.
google.oauth2.id_token._GOOGLE_OAUTH2_CERTS_URL = IDP + "/oauth2/v1/certs"


def id_token_for(client_id):
    """An ID token for alice from the given client, without a browser."""
    r = requests.post(
        IDP + "/test/token",
        json={"client_id": client_id, "username": "alice", "scope": "openid email profile"},
        headers={"Authorization": "Bearer " + API_KEY},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["id_token"]


def sign_in(token, client_id):
    """What the backend does with a token: google-auth's checks (signature,
    iss, aud, exp), then its own: a verified address in the Workspace domain."""
    claims = google.oauth2.id_token.verify_oauth2_token(token, Request(), audience=client_id)
    if not claims.get("email_verified"):
        raise ValueError("the e-mail address is not verified")
    if claims.get("hd") != HOSTED_DOMAIN:
        raise ValueError("hd is %r, not %s" % (claims.get("hd"), HOSTED_DOMAIN))
    return claims


failed = False


def expect(client_id, accepted):
    global failed
    try:
        claims = sign_in(id_token_for(client_id), client_id)
        result = "accepted (sub %s, iss %s)" % (claims["sub"], claims["iss"])
        ok = accepted
    except ValueError as e:
        result = "refused: %s" % e
        ok = not accepted
    print("%-26s %s%s" % (client_id, result, "" if ok else "  <-- wrong"))
    failed = failed or not ok


expect("web", True)
# Google also issues the issuer without the scheme; google-auth accepts both.
expect("web-issuer-without-scheme", True)
expect("web-bad-signature", False)
expect("web-expired", False)
expect("web-wrong-audience", False)
expect("web-wrong-hd", False)

# verify_token takes the JWKS URL directly.
token = id_token_for("web")
claims = google.oauth2.id_token.verify_token(
    token, Request(), audience="web", certs_url=IDP + "/oauth2/v3/certs"
)
print("verify_token with the JWKS: sub", claims["sub"])

sys.exit(1 if failed else 0)
