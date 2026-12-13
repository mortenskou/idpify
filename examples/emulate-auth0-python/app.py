"""Uses auth0-python's authentication client and TokenVerifier against
IdPify's Auth0 profile: the password grant for an API, ID token
verification, userinfo, client credentials and revocation, and the fault
tokens refused.

IDP_DOMAIN is IdPify's host and port, as Auth0's tenant domain (default
localhost:8080; the SDK always uses https). IDP_CLIENT_SECRET is the web
client's secret. REQUESTS_CA_BUNDLE and SSL_CERT_FILE name IdPify's
certificate when it is self-signed.
"""
import os
import sys

from auth0.authentication import GetToken, RevokeToken, Users
from auth0.authentication.token_verifier import AsymmetricSignatureVerifier, TokenVerifier

DOMAIN = os.environ.get("IDP_DOMAIN", "localhost:8080")
SECRET = os.environ["IDP_CLIENT_SECRET"]
API = "https://api.example.com/"
# Auth0's issuer has a trailing slash; the keys are at /.well-known/jwks.json.
ISSUER = "https://%s/" % DOMAIN
signature = AsymmetricSignatureVerifier("https://%s/.well-known/jwks.json" % DOMAIN)

failed = False


def report(name, ok, result):
    global failed
    print("%-30s %s%s" % (name, result, "" if ok else "  <-- wrong"))
    failed = failed or not ok


def login(client_id):
    # IdPify's test-mode password grant; Auth0's password-realm is not emulated.
    return GetToken(DOMAIN, client_id, client_secret=SECRET).login(
        "alice", "alice-pass", scope="openid profile email offline_access",
        audience=API, grant_type="password",
    )


# A user's tokens for the API.
tokens = login("web")
claims = TokenVerifier(signature_verifier=signature, issuer=ISSUER, audience="web").verify(tokens["id_token"])
report("ID token (web)", claims["sub"] == "auth0|alice-1", "accepted, sub %s" % claims["sub"])
info = Users(DOMAIN).userinfo(tokens["access_token"])
report("userinfo", info.get("email") == "alice@example.test", "email %s" % info.get("email"))

# The fault clients' ID tokens must be refused.
for client_id in ["web-bad-signature", "web-expired", "web-wrong-audience", "web-wrong-issuer"]:
    try:
        TokenVerifier(signature_verifier=signature, issuer=ISSUER, audience=client_id).verify(login(client_id)["id_token"])
        report("ID token (%s)" % client_id, False, "accepted")
    except Exception as e:  # TokenValidationError
        report("ID token (%s)" % client_id, True, "refused: %s" % e)

# Machine to machine: client credentials for the API.
m2m = GetToken(DOMAIN, "reporting", client_secret=SECRET).client_credentials(API)
report("client credentials", m2m.get("token_type") == "Bearer", "token_type %s, expires_in %s" % (m2m.get("token_type"), m2m.get("expires_in")))

# Revoking the refresh token, then using it, fails.
RevokeToken(DOMAIN, "web", client_secret=SECRET).revoke_refresh_token(tokens["refresh_token"])
try:
    GetToken(DOMAIN, "web", client_secret=SECRET).refresh_token(tokens["refresh_token"])
    report("revoked refresh token", False, "still works")
except Exception as e:  # Auth0Error
    report("revoked refresh token", True, "refused: %s" % e)

sys.exit(1 if failed else 0)
