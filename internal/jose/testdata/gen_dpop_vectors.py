"""Generate independently made DPoP proof vectors (RFC 9449) for the proof
verifier (VerifyDPoPProof) and the RFC 7638 thumbprint, with the
`cryptography` package and hashlib only (no JWT library).
Run inside this directory: python3 -I gen_dpop_vectors.py .

It makes an RSA 2048 key (and one of 8192 bits, the largest allowed) and a
P-256 key that a client holds, computes their RFC 7638 thumbprints itself,
and writes proofs signed with them. Each vector says whether the verifier
must accept the proof and, for an accepted one, the thumbprint it must
report. The invalid ones are the pitfalls of a JWT that carries its own
key: alg none, HMAC keyed with the public key, an algorithm that does not
fit the key, DER ECDSA signatures, private key parts in jwk, an RSA key
under 2048 or over 8192 bits, key URLs, certificates and crit in the
header, another typ, a missing jwk and a signature by another key. The
claims are not checked by the verifier (they depend on the request), so
they are fixed."""
import base64, hashlib, hmac, json, os, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

out = sys.argv[1]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def uint(n, size=None):
    if size is None:
        size = (n.bit_length() + 7) // 8
    return n.to_bytes(size, "big")


def rsa_jwk(key, **extra):
    pn = key.public_key().public_numbers()
    j = {"kty": "RSA", "n": b64(uint(pn.n)), "e": b64(uint(pn.e))}
    j.update(extra)
    return j


def ec_jwk(key, **extra):
    pn = key.public_key().public_numbers()
    j = {"kty": "EC", "crv": "P-256", "x": b64(uint(pn.x, 32)), "y": b64(uint(pn.y, 32))}
    j.update(extra)
    return j


def thumbprint(jwk):
    # RFC 7638 section 3: the required members only, sorted, no whitespace.
    required = {"RSA": ("e", "kty", "n"), "EC": ("crv", "kty", "x", "y")}[jwk["kty"]]
    canon = json.dumps({k: jwk[k] for k in required}, separators=(",", ":"), sort_keys=True)
    return b64(hashlib.sha256(canon.encode()).digest())


def compact(header, claims):
    return b64(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64(json.dumps(claims, separators=(",", ":")).encode())


def rs256(key, si):
    return key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())


def ps256(key, si):
    return key.sign(si.encode(), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


def es256_der(key, si):
    return key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))


def es256(key, si):
    r, s = decode_dss_signature(es256_der(key, si))
    return uint(r, 32) + uint(s, 32)


def sign(header, signer):
    si = compact(header, claims)
    return si + "." + b64(signer(si))


rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
other = ec.generate_private_key(ec.SECP256R1())
weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
largest = rsa.generate_private_key(public_exponent=65537, key_size=8192)
oversize = rsa.generate_private_key(public_exponent=65537, key_size=8200)
claims = {"jti": "j1", "htm": "POST", "htu": "http://idp.test/token", "iat": 1700000000}
vectors = []


def add(name, token, valid, jkt=""):
    vectors.append({"name": name, "token": token, "valid": valid, "jkt": jkt})


def hdr(alg, jwk, **extra):
    h = {"typ": "dpop+jwt", "alg": alg, "jwk": jwk}
    h.update(extra)
    return h


RJ, EJ = rsa_jwk(rsa_key), ec_jwk(ec_key)

# Valid proofs.
add("RS256", sign(hdr("RS256", RJ), lambda si: rs256(rsa_key, si)), True, thumbprint(RJ))
add("PS256", sign(hdr("PS256", RJ), lambda si: ps256(rsa_key, si)), True, thumbprint(RJ))
add("ES256", sign(hdr("ES256", EJ), lambda si: es256(ec_key, si)), True, thumbprint(EJ))
LJ = rsa_jwk(largest)
add("RS256 by an 8192-bit key", sign(hdr("RS256", LJ), lambda si: rs256(largest, si)), True, thumbprint(LJ))
# Members that are not part of the thumbprint do not change it.
ej_extra = ec_jwk(ec_key, kid="k1", use="sig", alg="ES256")
add("ES256 with kid, use and alg in jwk", sign(hdr("ES256", ej_extra, kid="ignored"), lambda si: es256(ec_key, si)), True, thumbprint(ej_extra))

# Invalid proofs.
add("typ JWT", sign(dict(hdr("ES256", EJ), typ="JWT"), lambda si: es256(ec_key, si)), False)
add("no typ", sign({"alg": "ES256", "jwk": EJ}, lambda si: es256(ec_key, si)), False)
add("alg none", compact(hdr("none", EJ), claims) + ".", False)
for label, secret in (("public JWK JSON", json.dumps(RJ, separators=(",", ":")).encode()),
                      ("modulus", uint(rsa_key.public_key().public_numbers().n))):
    add("HS256 keyed with the " + label, sign(hdr("HS256", RJ), lambda si, k=secret: hmac.new(k, si.encode(), hashlib.sha256).digest()), False)
add("RS256 header on the EC key", sign(hdr("RS256", EJ), lambda si: rs256(rsa_key, si)), False)
add("ES256 header on the RSA key", sign(hdr("ES256", RJ), lambda si: es256(ec_key, si)), False)
add("ES256 DER signature", sign(hdr("ES256", EJ), lambda si: es256_der(ec_key, si)), False)
add("RS384", sign(hdr("RS384", RJ), lambda si: rsa_key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA384())), False)
pd = ec_key.private_numbers().private_value
add("private part d in jwk", sign(hdr("ES256", ec_jwk(ec_key, d=b64(uint(pd, 32)))), lambda si: es256(ec_key, si)), False)
add("1024-bit RSA key", sign(hdr("RS256", rsa_jwk(weak)), lambda si: rs256(weak, si)), False)
add("8200-bit RSA key", sign(hdr("RS256", rsa_jwk(oversize)), lambda si: rs256(oversize, si)), False)
add("x5c header", sign(hdr("ES256", EJ, x5c=["MIIB"]), lambda si: es256(ec_key, si)), False)
add("x5u header", sign(hdr("ES256", EJ, x5u="http://evil.test/cert"), lambda si: es256(ec_key, si)), False)
add("jku header", sign(hdr("ES256", EJ, jku="http://evil.test/jwks"), lambda si: es256(ec_key, si)), False)
add("crit header", sign(hdr("ES256", EJ, crit=["htm"]), lambda si: es256(ec_key, si)), False)
add("no jwk", sign({"typ": "dpop+jwt", "alg": "ES256"}, lambda si: es256(ec_key, si)), False)
add("jwk not an object", sign(hdr("ES256", thumbprint(EJ)), lambda si: es256(ec_key, si)), False)
add("signature by another key", sign(hdr("ES256", EJ), lambda si: es256(other, si)), False)
good = sign(hdr("ES256", EJ), lambda si: es256(ec_key, si))
h, _, sig = good.split(".")
add("payload changed after signing", h + "." + b64(json.dumps(dict(claims, htm="GET"), separators=(",", ":")).encode()) + "." + sig, False)
add("encrypted (five parts)", b64(b'{"alg":"RSA-OAEP","enc":"A256GCM"}') + ".a.b.c.d", False)

with open(os.path.join(out, "dpop_vectors.json"), "w") as f:
    json.dump({"vectors": vectors}, f, indent=1)
    f.write("\n")
