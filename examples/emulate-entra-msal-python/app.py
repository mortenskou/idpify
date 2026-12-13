"""MSAL for Python against IdPify's Entra ID profile: client credentials,
the password flow, on-behalf-of and its refresh.

IDP_URL is IdPify's https address (default https://idp); MSAL requires
https, and REQUESTS_CA_BUNDLE names IdPify's certificate when it is
self-signed. The password flow runs only on port 443: MSAL asks the user
realm at the authority's host without the port. IDP_TEST_API_KEY is the test
API key, for the user's token on any other port.
"""
import base64
import json
import os
import sys
from urllib.parse import urlparse

import msal
import requests

IDP = os.environ.get("IDP_URL", "https://idp")
TENANT = "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"
AUTHORITY = "%s/%s" % (IDP, TENANT)

failed = False


def claims(jwt):
    """A token's claims, for display; MSAL leaves checking them to the API."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def check(name, ok, detail):
    global failed
    print("%-26s %s%s" % (name, detail, "" if ok else "  <-- wrong"))
    failed = failed or not ok


def confidential(client_id, secret_env):
    # validate_authority=False: the authority is not a Microsoft host.
    return msal.ConfidentialClientApplication(
        client_id, client_credential=os.environ[secret_env], authority=AUTHORITY, validate_authority=False
    )


# 1. Client credentials: an app-only token for the stock API.
r = confidential("daemon", "IDP_CLIENT_SECRET").acquire_token_for_client(scopes=["api://api-b/.default"])
if "access_token" not in r:
    sys.exit("client credentials: %s" % r)
c = claims(r["access_token"])
check("client credentials", c["aud"] == "api-b" and c.get("idtyp") == "app",
      "aud %s, idtyp %s" % (c["aud"], c.get("idtyp")))

# 2. The password flow (only on port 443), giving alice's token for API A.
if urlparse(IDP).port in (None, 443):
    app = msal.PublicClientApplication("desktop", authority=AUTHORITY, validate_authority=False)
    r = app.acquire_token_by_username_password("alice", "alice-pass", scopes=["api://api-a/access_as_user"])
    if "access_token" not in r:
        sys.exit("password flow: %s" % r)
    user_token = r["access_token"]
    idc = r["id_token_claims"]
    check("password flow", idc["tid"] == TENANT, "oid %s, tid %s" % (idc["oid"], idc["tid"]))
else:
    print("%-26s %s" % ("password flow", "skipped: IdPify is not on port 443"))
    r = requests.post(
        IDP + "/test/token",
        json={"client_id": "desktop", "username": "alice", "scope": "openid api://api-a/access_as_user"},
        headers={"Authorization": "Bearer " + os.environ["IDP_TEST_API_KEY"]},
        timeout=10,
    )
    r.raise_for_status()
    user_token = r.json()["access_token"]
c = claims(user_token)
check("alice's token for API A", c["aud"] == "api-a" and c.get("scp") == "access_as_user",
      "aud %s, scp %s" % (c["aud"], c.get("scp")))

# 3. On-behalf-of: API A calls API B as alice.
api_a = confidential("api-a", "IDP_API_A_SECRET")
r = api_a.acquire_token_on_behalf_of(user_assertion=user_token, scopes=["api://api-b/.default"])
if "access_token" not in r:
    sys.exit("on-behalf-of: %s" % r)
c = claims(r["access_token"])
check("on-behalf-of", c["aud"] == "api-b" and c["azp"] == "api-a" and c["oid"] == claims(user_token)["oid"],
      "aud %s, azp %s, scp %s" % (c["aud"], c["azp"], c.get("scp")))

# 4. Refreshing the on-behalf-of token (MSAL asked for offline_access).
r = api_a.acquire_token_by_refresh_token(r["refresh_token"], scopes=["api://api-b/.default"])
if "access_token" not in r:
    sys.exit("refresh: %s" % r)
c = claims(r["access_token"])
check("refresh of on-behalf-of", c["aud"] == "api-b" and c["azp"] == "api-a", "aud %s, azp %s" % (c["aud"], c["azp"]))

sys.exit(1 if failed else 0)
