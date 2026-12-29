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
check the modulus bounds. The "added" set holds an RSA, a P-384 and an
Ed25519 key for RS384, RS512, ES384 and EdDSA, with the pitfalls of those
algorithms: a key of the other curve or type, a DER ES384 signature, and an
EdDSA signature by another key.

A second list checks VerifySecretJWT (client_secret_jwt) and VerifySecret
(HS256 ID token hints): HS256 tokens MACed with the client secret, valid and
with the pitfalls of HMAC JWTs. secret_signed holds the exact HS256 ID and
logout tokens SignSecret must produce for fixed claims."""
import base64, hashlib, hmac, json, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519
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


def p384_jwk(key, kid, **extra):
    pn = key.public_key().public_numbers()
    j = {"kty": "EC", "crv": "P-384", "kid": kid, "x": b64(uint(pn.x, 48)), "y": b64(uint(pn.y, 48))}
    j.update(extra)
    return j


def ed_jwk(key, kid, **extra):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    j = {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(raw)}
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


def rs(key, si, h):
    return key.sign(si.encode(), padding.PKCS1v15(), h)


def es384_der(key, si):
    return key.sign(si.encode(), ec.ECDSA(hashes.SHA384()))


def es384(key, si):
    r, s = decode_dss_signature(es384_der(key, si))
    return uint(r, 48) + uint(s, 48)


def sign(header, claims, signer):
    si = compact(header, claims)
    return si + "." + b64(signer(si))


rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
p384_key = ec.generate_private_key(ec.SECP384R1())
ed_key = ed25519.Ed25519PrivateKey.generate()
other_ed = ed25519.Ed25519PrivateKey.generate()

# The largest modulus allowed, and one just above it.
largest = rsa.generate_private_key(public_exponent=65537, key_size=8192)
oversize = rsa.generate_private_key(public_exponent=65537, key_size=8200)
enc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

sets = {
    "client": {"keys": [rsa_jwk(rsa_key, "rsa1", use="sig"), ec_jwk(ec_key, "ec1")]},
    "largest": {"keys": [rsa_jwk(largest, "big")]},
    # The same keys, each limited to one algorithm by its own alg.
    "pinned": {"keys": [rsa_jwk(rsa_key, "rsa1", alg="RS256"), ec_jwk(ec_key, "ec1", alg="ES256")]},
    # RS384, RS512, ES384 and EdDSA: an RSA, a P-256, a P-384 and an Ed25519 key.
    "added": {"keys": [rsa_jwk(rsa_key, "rsa1"), ec_jwk(ec_key, "ec1"), p384_jwk(p384_key, "p384"), ed_jwk(ed_key, "ed")]},
    # The RSA key pinned to RS512.
    "pinned512": {"keys": [rsa_jwk(rsa_key, "rsa1", alg="RS512")]},
    # A signature key and an encryption key (use enc), which never verifies.
    "withenc": {"keys": [rsa_jwk(rsa_key, "rsa1", use="sig"), rsa_jwk(enc_key, "enc1", use="enc")]},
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
add("PS384 (not supported)", "client", sign({"alg": "PS384", "kid": "rsa1"}, claims,
                                            lambda si: rsa_key.sign(si.encode(), padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())), False)

# The added algorithms.
add("RS384", "added", sign({"alg": "RS384", "kid": "rsa1"}, claims, lambda si: rs(rsa_key, si, hashes.SHA384())), True)
add("RS512", "added", sign({"alg": "RS512", "kid": "rsa1"}, claims, lambda si: rs(rsa_key, si, hashes.SHA512())), True)
add("RS512 without kid", "added", sign({"alg": "RS512"}, claims, lambda si: rs(rsa_key, si, hashes.SHA512())), True)
add("RS512 on a key pinned to RS512", "pinned512", sign({"alg": "RS512", "kid": "rsa1"}, claims, lambda si: rs(rsa_key, si, hashes.SHA512())), True)
add("ES384 raw r||s", "added", sign({"alg": "ES384", "kid": "p384"}, claims, lambda si: es384(p384_key, si)), True)
add("ES384 without kid", "added", sign({"alg": "ES384"}, claims, lambda si: es384(p384_key, si)), True)
add("EdDSA", "added", sign({"alg": "EdDSA", "kid": "ed"}, claims, lambda si: ed_key.sign(si.encode())), True)
add("EdDSA without kid", "added", sign({"alg": "EdDSA"}, claims, lambda si: ed_key.sign(si.encode())), True)
add("RS384 signature under an RS512 header", "added", sign({"alg": "RS512", "kid": "rsa1"}, claims, lambda si: rs(rsa_key, si, hashes.SHA384())), False)
add("RS256 on a key pinned to RS512", "pinned512", sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(rsa_key, si)), False)
add("ES384 DER signature", "added", sign({"alg": "ES384", "kid": "p384"}, claims, lambda si: es384_der(p384_key, si)), False)
add("ES384 header on the P-256 key", "added", sign({"alg": "ES384", "kid": "ec1"}, claims, lambda si: es384(p384_key, si)), False)
add("ES256 header on the P-384 key", "added", sign({"alg": "ES256", "kid": "p384"}, claims, lambda si: es256(ec_key, si)), False)
add("ES256 signature by the P-384 key (SHA-256, 96 bytes)", "added",
    sign({"alg": "ES256", "kid": "p384"}, claims,
         lambda si: (lambda rs_: uint(rs_[0], 48) + uint(rs_[1], 48))(decode_dss_signature(p384_key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))))), False)
add("EdDSA header on the RSA key", "added", sign({"alg": "EdDSA", "kid": "rsa1"}, claims, lambda si: ed_key.sign(si.encode())), False)
add("ES256 header on the Ed25519 key", "added", sign({"alg": "ES256", "kid": "ed"}, claims, lambda si: es256(ec_key, si)), False)
add("EdDSA by another key", "added", sign({"alg": "EdDSA", "kid": "ed"}, claims, lambda si: other_ed.sign(si.encode())), False)
add("EdDSA by another key, no kid", "added", sign({"alg": "EdDSA"}, claims, lambda si: other_ed.sign(si.encode())), False)
add("Ed25519 as alg (RFC 9864, not supported)", "added", sign({"alg": "Ed25519", "kid": "ed"}, claims, lambda si: ed_key.sign(si.encode())), False)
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
add("RS256 beside an encryption key", "withenc", sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(rsa_key, si)), True)
add("RS256 by the encryption key, its kid", "withenc", sign({"alg": "RS256", "kid": "enc1"}, claims, lambda si: rs256(enc_key, si)), False)
add("RS256 by the encryption key, no kid", "withenc", sign({"alg": "RS256"}, claims, lambda si: rs256(enc_key, si)), False)
add("signature not base64url", "client", good[:good.rindex(".") + 1] + "+/=", False)

# client_secret_jwt: assertions MACed with the client secret, verified with
# VerifySecretJWT. HMAC from cryptography, not Python's hmac module.
from cryptography.hazmat.primitives import hmac as chmac

secret = "kq3T7v9XwZr2Lp8Nc4Hd6Fj1Bm5Sg0Ya-client-secret"
other_secret = "kq3T7v9XwZr2Lp8Nc4Hd6Fj1Bm5Sg0Yb-client-secret"


def mac(key, si, algorithm=hashes.SHA256()):
    h = chmac.HMAC(key.encode(), algorithm)
    h.update(si.encode())
    return h.finalize()


secret_vectors = []


def add_secret(name, token, valid):
    secret_vectors.append({"name": name, "token": token, "valid": valid})


add_secret("HS256", sign({"alg": "HS256", "typ": "JWT"}, claims, lambda si: mac(secret, si)), True)
add_secret("HS256 with a kid", sign({"alg": "HS256", "kid": "anything"}, claims, lambda si: mac(secret, si)), True)
add_secret("HS256 with another secret", sign({"alg": "HS256"}, claims, lambda si: mac(other_secret, si)), False)
hs = sign({"alg": "HS256"}, claims, lambda si: mac(secret, si))
hh, _, hsig = hs.split(".")
hchanged = dict(claims, sub="admin")
add_secret("payload changed after MACing", hh + "." + b64(json.dumps(hchanged, separators=(",", ":")).encode()) + "." + hsig, False)
add_secret("signature truncated to 16 bytes", hs[:hs.rindex(".") + 1] + b64(mac(secret, hs[:hs.rindex(".")])[:16]), False)
add_secret("empty signature", hs[:hs.rindex(".") + 1], False)
add_secret("alg none", compact({"alg": "none"}, claims) + ".", False)
add_secret("HS384", sign({"alg": "HS384"}, claims, lambda si: mac(secret, si, hashes.SHA384())), False)
add_secret("HS512", sign({"alg": "HS512"}, claims, lambda si: mac(secret, si, hashes.SHA512())), False)
add_secret("lower-case hs256", sign({"alg": "hs256"}, claims, lambda si: mac(secret, si)), False)
add_secret("RS256 by the client's key", sign({"alg": "RS256", "kid": "rsa1"}, claims, lambda si: rs256(rsa_key, si)), False)
add_secret("crit header", sign({"alg": "HS256", "crit": ["exp"]}, claims, lambda si: mac(secret, si)), False)
add_secret("jwk header", sign({"alg": "HS256", "jwk": {"kty": "oct", "k": b64(secret.encode())}}, claims, lambda si: mac(secret, si)), False)
add_secret("jku header", sign({"alg": "HS256", "jku": "http://evil.test/jwks"}, claims, lambda si: mac(secret, si)), False)
add_secret("encrypted (five parts)", b64(b'{"alg":"dir","enc":"A256GCM"}') + ".a.b.c.d", False)

# HS256 ID tokens IdPify signs with a client's secret (SignSecret): the
# exact token for fixed claims, with the keys sorted and no spaces as Go's
# encoding/json writes them, so SignSecret must produce it byte for byte.
id_claims = {"aud": "web", "exp": 1700003600, "iat": 1700000000, "iss": "https://idp.test", "nonce": "n-0S6_WzA2Mj", "sub": "alice"}


def sorted_compact(header, claims):
    return b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode()) + "." + \
        b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())


si = sorted_compact({"alg": "HS256", "typ": "JWT"}, id_claims)
secret_signed = {"claims": id_claims, "typ": "JWT", "token": si + "." + b64(mac(secret, si))}
si = sorted_compact({"alg": "HS256", "typ": "logout+jwt"}, id_claims)
secret_signed_logout = {"claims": id_claims, "typ": "logout+jwt", "token": si + "." + b64(mac(secret, si))}

# A key set the verifier must refuse as a whole: an 8200-bit RSA key.
invalid_sets = {
    "8200-bit RSA key": {"keys": [rsa_jwk(oversize, "huge")]},
    "P-521 key": {"keys": [(lambda k: {"kty": "EC", "crv": "P-521", "kid": "p521",
                                        "x": b64(uint(k.public_key().public_numbers().x, 66)),
                                        "y": b64(uint(k.public_key().public_numbers().y, 66))})(ec.generate_private_key(ec.SECP521R1()))]},
    "Ed448 key": {"keys": [{"kty": "OKP", "crv": "Ed448", "kid": "ed448", "x": b64(os.urandom(57))}]},
    "Ed25519 key with a private part": {"keys": [ed_jwk(ed_key, "ed", d=b64(ed_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())))]},
    "Ed25519 key of 31 bytes": {"keys": [ed_jwk(ed_key, "ed", x=b64(os.urandom(31)))]},
    "P-384 key with alg ES256": {"keys": [p384_jwk(p384_key, "p384", alg="ES256")]},
}

with open(os.path.join(out, "jwt_vectors.json"), "w") as f:
    json.dump({"sets": sets, "invalid_sets": invalid_sets, "vectors": vectors,
               "secret": secret, "secret_vectors": secret_vectors,
               "secret_signed": [secret_signed, secret_signed_logout]}, f, indent=1)
    f.write("\n")
