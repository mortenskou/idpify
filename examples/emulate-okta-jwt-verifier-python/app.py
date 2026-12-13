"""Verifies IdPify's access and ID tokens with okta-jwt-verifier, as an API
and a web app protected by Okta do, and checks that the fault tokens are
refused.

IDP_URL is IdPify's https address (default https://localhost:8080; the
library requires https) and IDP_TEST_API_KEY its test API key; tokens come
from /test/token. SSL_CERT_FILE and REQUESTS_CA_BUNDLE name IdPify's
certificate when it is self-signed.
"""
import asyncio
import os
import sys

import requests
from okta_jwt_verifier import AccessTokenVerifier, IDTokenVerifier

IDP = os.environ.get("IDP_URL", "https://localhost:8080")
API_KEY = os.environ["IDP_TEST_API_KEY"]
ISSUER = IDP + "/oauth2/default"
AUDIENCE = "api://default"


def tokens_for(client_id):
    """Access and ID tokens for alice from the given client, without a browser."""
    r = requests.post(
        IDP + "/test/token",
        json={"client_id": client_id, "username": "alice", "scope": "openid profile groups", "nonce": "n-0S6"},
        headers={"Authorization": "Bearer " + API_KEY},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


async def check(client_id, accepted):
    tokens = tokens_for(client_id)
    results = []
    try:
        await AccessTokenVerifier(issuer=ISSUER, audience=AUDIENCE).verify(tokens["access_token"])
        results.append(("access token", None))
    except Exception as e:  # the library raises JWTValidationException and jose errors
        results.append(("access token", e))
    try:
        await IDTokenVerifier(issuer=ISSUER, client_id=client_id, audience=client_id).verify(
            tokens["id_token"], nonce="n-0S6"
        )
        results.append(("ID token", None))
    except Exception as e:
        results.append(("ID token", e))
    ok = True
    for kind, err in results:
        good = (err is None) == accepted
        ok = ok and good
        result = "accepted" if err is None else "refused: %s" % str(err).splitlines()[0]
        print("%-20s %-13s %s%s" % (client_id, kind, result, "" if good else "  <-- wrong"))
    return ok


async def main():
    ok = await check("web", True)
    for client_id in ["web-wrong-audience", "web-wrong-issuer", "web-bad-signature", "web-expired", "web-alg-none"]:
        ok = await check(client_id, False) and ok
    return ok


sys.exit(0 if asyncio.run(main()) else 1)
