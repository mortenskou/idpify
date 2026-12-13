"""Generate independently signed JWT vectors for the client-key verifier
(VerifyClientJWT) with the `cryptography` package only (no JWT library).
Run inside this directory: python3 -I gen_jwt_vectors.py .

It makes an RSA 2048 key and a P-256 key that the client "holds" (its public
JWK set), a second RSA key the client does not hold (the attacker's), and
signs tokens with them. Each vector names the key set to verify against and
whether the verifier must accept the token. The invalid ones are the known
pitfalls of JWS verification: wrong key, changed payload, alg none, HMAC
keyed with the public key, an algorithm that does not fit the key, DER
ECDSA signatures, a PSS salt longer than the hash, crit headers, keys and key
URLs in the header, an unknown kid, and an encrypted (five-part) token. Key
sets with RSA keys at the size limits (8192 bits accepted, 8200 refused)
check the modulus bounds."""
import base64, hashlib, hmac, json, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

out = sys.argv[1]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def uint(n, size=None):
    if size is None:
        size = (n.bit_length() + 7) // 8
    return n.to_bytes(size, "big")


def rsa_jwk(key, kid, **extra):
    pn = key.public_key().public_numbers()
    j = {"kty": "RSA", "kid": kid, "n": b64(uint(pn.n)), "e": b64(uint(pn.e))}
    j.update(extra)
    return j


def ec_jwk(key, kid, **extra):
    pn = key.public_key().public_numbers()
    j = {"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(uint(pn.x, 32)), "y": b64(uint(pn.y, 32))}
    j.update(extra)
    return j


def compact(header, claims):
    return b64(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64(json.dumps(claims, separators=(",", ":")).encode())


def rs256(key, si):
    return key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())


def ps256(key, si, salt=32):
    return key.sign(si.encode(), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt), hashes.SHA256())


def es256_der(key, si):
    return key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))


def es256(key, si):
    r, s = decode_dss_signature(es256_der(key, si))
    return uint(r, 32) + uint(s, 32)


def sign(header, claims, signer):
    si = compact(header, claims)
    return si + "." + b64(signer(si))


rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# The largest modulus allowed, and one just above it.
largest = rsa.generate_private_key(public_exponent=65537, key_size=8192)
oversize = rsa.generate_private_key(public_exponent=65537, key_size=8200)

sets = {
    "client": {"keys": [rsa_jwk(rsa_key, "rsa1", use="sig"), ec_jwk(ec_key, "ec1")]},
    "largest": {"keys": [rsa_jwk(largest, "big")]},
    # The same keys, each limited to one algorithm by its own alg.
    "pinned": {"keys": [rsa_jwk(rsa_key, "rsa1", alg="RS256"), ec_jwk(ec_key, "ec1", alg="ES256")]},
}
claims = {"iss": "api", "sub": "api", "aud": "http://idp.test", "jti": "j1", "exp": 4102444800}
vectors = []


def add(name, keyset, token, valid):
    vectors.append({"name": name, "set": keyset, "token": token, "valid": valid})


# Valid tokens.
add("RS256 with kid", "client", sign({"alg": "RS256", "kid": "rsa1", "typ": "JWT"}, claims, lambda si: rs256(rsa_key, si)), True)
add("RS256 without kid", "client", sign({"alg": "RS256"}, claims, lambda si: rs256(rsa_key, si)), True)
add("PS256 salt = hash length", "client", sign({"alg": "PS256", "kid": "rsa1"}, claims, lambda si: ps256(rsa_key, si)), True)
add("ES256 raw r||s", "client", sign({"alg": "ES256", "kid": "ec1"}, claims, lambda si: es256(ec_key, si)), True)
add("ES256 without kid", "client", sign({"alg": "ES256"}, claims, lambda si: es256(ec_key, si)), True)
add("RS256 on a key pinned to RS256", "pinned", sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(rsa_key, si)), True)

add("RS256 by an 8192-bit key", "largest", sign({"alg": "RS256", "kid": "big"}, claims, lambda si: rs256(largest, si)), True)
add("PS256 by an 8192-bit key", "largest", sign({"alg": "PS256", "kid": "big"}, claims, lambda si: ps256(largest, si)), True)

# Invalid tokens.
add("wrong key, kid of the client key", "client", sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(attacker, si)), False)
add("wrong key, no kid", "client", sign({"alg": "RS256"}, claims, lambda si: rs256(attacker, si)), False)
good = sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(rsa_key, si))
h, _, sig = good.split(".")
changed = dict(claims, sub="admin")
add("payload changed after signing", "client", h + "." + b64(json.dumps(changed, separators=(",", ":")).encode()) + "." + sig, False)
add("alg none", "client", compact({"alg": "none"}, claims) + ".", False)
add("alg none with kid", "client", compact({"alg": "none", "kid": "rsa1"}, claims) + ".", False)
der = rsa_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
pem = rsa_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
jwk_json = json.dumps(sets["client"]["keys"][0], separators=(",", ":")).encode()
for label, secret in (("public key DER", der), ("public key PEM", pem), ("public JWK JSON", jwk_json)):
    add("HS256 keyed with the " + label, "client",
        sign({"alg": "HS256", "kid": "rsa1"}, claims, lambda si, k=secret: hmac.new(k, si.encode(), hashlib.sha256).digest()), False)
add("RS256 header on the EC key", "client", sign({"alg": "RS256", "kid": "ec1"}, claims, lambda si: rs256(rsa_key, si)), False)
add("ES256 header on the RSA key", "client", sign({"alg": "ES256", "kid": "rsa1"}, claims, lambda si: es256(ec_key, si)), False)
add("ES256 DER signature", "client", sign({"alg": "ES256", "kid": "ec1"}, claims, lambda si: es256_der(ec_key, si)), False)
add("PS256 maximum salt length", "client",
    sign({"alg": "PS256", "kid": "rsa1"}, claims, lambda si: ps256(rsa_key, si, padding.PSS.MAX_LENGTH)), False)
add("PS256 on a key pinned to RS256", "pinned", sign({"alg": "PS256", "kid": "rsa1"}, claims, lambda si: ps256(rsa_key, si)), False)
add("RS384", "client", sign({"alg": "RS384", "kid": "rsa1"}, claims,
                            lambda si: rsa_key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA384())), False)
add("crit header", "client", sign({"alg": "RS256", "kid": "rsa1", "crit": ["exp"]}, claims, lambda si: rs256(rsa_key, si)), False)
add("embedded jwk of the attacker", "client",
    sign({"alg": "RS256", "jwk": rsa_jwk(attacker, "evil")}, claims, lambda si: rs256(attacker, si)), False)
add("embedded jwk of the client key", "client",
    sign({"alg": "RS256", "kid": "rsa1", "jwk": rsa_jwk(rsa_key, "rsa1")}, claims, lambda si: rs256(rsa_key, si)), False)
add("jku header", "client", sign({"alg": "RS256", "kid": "rsa1", "jku": "http://evil.test/jwks"}, claims, lambda si: rs256(rsa_key, si)), False)
add("x5u header", "client", sign({"alg": "RS256", "kid": "rsa1", "x5u": "http://evil.test/cert"}, claims, lambda si: rs256(rsa_key, si)), False)
add("x5c header", "client", sign({"alg": "RS256", "kid": "rsa1", "x5c": ["MIIB"]}, claims, lambda si: rs256(rsa_key, si)), False)
add("unknown kid", "client", sign({"alg": "RS256", "kid": "nope"}, claims, lambda si: rs256(rsa_key, si)), False)
add("encrypted (five parts)", "client", b64(b'{"alg":"RSA-OAEP","enc":"A256GCM"}') + ".a.b.c.d", False)
add("signature not base64url", "client", good[:good.rindex(".") + 1] + "+/=", False)

# A key set the verifier must refuse as a whole: an 8200-bit RSA key.
invalid_sets = {"8200-bit RSA key": {"keys": [rsa_jwk(oversize, "huge")]}}

with open(os.path.join(out, "jwt_vectors.json"), "w") as f:
    json.dump({"sets": sets, "invalid_sets": invalid_sets, "vectors": vectors}, f, indent=1)
    f.write("\n")
