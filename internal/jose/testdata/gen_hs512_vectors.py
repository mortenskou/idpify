"""HS512 tokens for the Keycloak profile's refresh tokens (SignHS512).

Python's standard library only (hmac, hashlib): the exact token for fixed
claims and a fixed key, with the header and claims keys sorted and no
spaces, as Go's encoding/json writes them, so SignHS512 must produce it
byte for byte. Run inside testdata: python3 -I gen_hs512_vectors.py .
"""
import base64
import hashlib
import hmac
import json
import os
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "."


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def compact(header, claims):
    return b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode()) + "." + \
        b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())


key = bytes(range(64))
vectors = []
for typ, claims in (
    ("JWT", {"aud": "https://idp.test/realms/r", "azp": "web", "exp": 1700001800, "iat": 1700000000,
             "iss": "https://idp.test/realms/r", "jti": "j1", "scope": "openid profile email", "sid": "s1",
             "sub": "0b3f6a4e-2c1d-5e7f-8a9b-0c1d2e3f4a5b", "typ": "Refresh"}),
    ("JWT", {"exp": 1700001800, "iat": 1700000000, "typ": "Offline"}),
):
    si = compact({"alg": "HS512", "typ": typ}, claims)
    vectors.append({"claims": claims, "typ": typ, "token": si + "." + b64(hmac.new(key, si.encode(), hashlib.sha512).digest())})

with open(os.path.join(out, "hs512_vectors.json"), "w") as f:
    json.dump({"key": b64(key), "vectors": vectors}, f, indent=1)
    f.write("\n")
