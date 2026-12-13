"""Verifies IdPify's ID tokens with the Firebase Admin SDK, as a backend
behind Firebase Authentication does, and checks that the fault tokens are
refused. The first token comes from the Identity Toolkit sign-in a Firebase
client SDK makes; the others from IdPify's test API.

IDP_URL is IdPify's address (default http://localhost:8080) and
IDP_TEST_API_KEY its test API key.
"""
import os
import sys

import firebase_admin
import google.auth.credentials
import requests
from firebase_admin import _token_gen, auth, credentials

IDP = os.environ.get("IDP_URL", "http://localhost:8080")
API_KEY = os.environ["IDP_TEST_API_KEY"]
PROJECT = "demo-idpify"

# The key URL is a module constant: point it at IdPify before initialize_app.
# Not FIREBASE_AUTH_EMULATOR_HOST: in emulator mode the SDK checks neither
# signatures nor times, so bad_signature, unknown_kid and expired would pass.
_token_gen.ID_TOKEN_CERT_URI = IDP + "/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"


class NoCredential(credentials.Base):
    """Verifying ID tokens needs no real service account."""

    def get_credential(self):
        return google.auth.credentials.AnonymousCredentials()


firebase_admin.initialize_app(NoCredential(), {"projectId": PROJECT})


def toolkit_sign_in():
    """signInWithEmailAndPassword, as the client SDK sends it."""
    r = requests.post(
        IDP + "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword",
        params={"key": "demo-api-key"},
        json={"email": "alice@example.test", "password": "alice-pass", "returnSecureToken": True},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["idToken"]


def test_token(client_id):
    """An ID token for alice from the given client, without a browser."""
    r = requests.post(
        IDP + "/test/token",
        json={"client_id": client_id, "username": "alice"},
        headers={"Authorization": "Bearer " + API_KEY},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["id_token"]


failed = False


def expect(name, token, accepted):
    global failed
    try:
        claims = auth.verify_id_token(token)
        result = "accepted (uid %s, provider %s)" % (claims["uid"], claims["firebase"]["sign_in_provider"])
        ok = accepted
    except (ValueError, auth.InvalidIdTokenError, auth.ExpiredIdTokenError) as e:
        result = "refused: %s" % str(e).split(". ")[0]
        ok = not accepted
    print("%-22s %s%s" % (name, result, "" if ok else "  <-- wrong"))
    failed = failed or not ok


expect("toolkit sign-in", toolkit_sign_in(), True)
expect("web", test_token("web"), True)
expect("web-wrong-project", test_token("web-wrong-project"), False)
expect("web-bad-signature", test_token("web-bad-signature"), False)
expect("web-unknown-kid", test_token("web-unknown-kid"), False)
expect("web-expired", test_token("web-expired"), False)

sys.exit(1 if failed else 0)
