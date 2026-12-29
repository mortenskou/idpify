"""Generate independent JWE vectors for DecryptJWE (and, through it, the
content encryption EncryptJWE shares) with the `cryptography` package only
(no JOSE library). Run inside this directory: python3 -I gen_jwe_vectors.py .

It makes the RSA 2048 key of a client (its private key is in the file, for
the test to decrypt with) and a second key the token is not encrypted to.
Valid vectors cover every key management algorithm (RSA-OAEP, RSA-OAEP-256)
with every content encryption (A128CBC-HS256, A256CBC-HS512, A128GCM,
A256GCM, RFC 7518 sections 5.2 and 5.3), and plaintexts of zero bytes and of
a whole number of AES blocks (a full padding block). Invalid vectors are the
known pitfalls of JWE decryption: a changed ciphertext, tag, IV or protected
header (the AAD), a truncated tag, another recipient's key, RSA1_5 and dir,
an unsupported content encryption, a content key of the wrong length, and,
for CBC, padding that is wrong under a correct tag."""
import base64, hmac, hashlib, json, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

out = sys.argv[1]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
other = rsa.generate_private_key(public_exponent=65537, key_size=2048)

ENCS = {  # content key length, IV length, HMAC hash (None: GCM)
    "A128CBC-HS256": (32, 16, hashlib.sha256),
    "A256CBC-HS512": (64, 16, hashlib.sha512),
    "A128GCM": (16, 12, None),
    "A256GCM": (32, 12, None),
}
OAEP = {"RSA-OAEP": hashes.SHA1, "RSA-OAEP-256": hashes.SHA256}


def wrap(alg, cek, to):
    h = OAEP[alg]
    return to.public_key().encrypt(cek, padding.OAEP(mgf=padding.MGF1(h()), algorithm=h(), label=None))


def pkcs7(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def seal(enc, cek, iv, plaintext, aad, pad=pkcs7):
    _, _, mac = ENCS[enc]
    if mac is None:
        sealed = AESGCM(cek).encrypt(iv, plaintext, aad)
        return sealed[:-16], sealed[-16:]
    mac_key, enc_key = cek[: len(cek) // 2], cek[len(cek) // 2:]
    e = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = e.update(pad(plaintext)) + e.finalize()
    al = (len(aad) * 8).to_bytes(8, "big")
    tag = hmac.new(mac_key, aad + iv + ct + al, mac).digest()[: len(mac_key)]
    return ct, tag


def token(alg, enc, plaintext, to=key, header=None, cek=None, pad=pkcs7):
    klen, ivlen, _ = ENCS.get(enc, (32, 12, None))
    hdr = header or {"alg": alg, "enc": enc, "cty": "JWT", "kid": "enc-1"}
    protected = b64(json.dumps(hdr, separators=(",", ":")).encode())
    cek = cek if cek is not None else os.urandom(klen)
    iv = os.urandom(ivlen)
    ct, tag = seal(enc if enc in ENCS else "A256GCM", cek, iv, plaintext, protected.encode(), pad)
    wrapped = wrap(alg if alg in OAEP else "RSA-OAEP", cek, to)
    return [protected, b64(wrapped), b64(iv), b64(ct), b64(tag)]


def flip(part):
    raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    raw = bytes([raw[0] ^ 1]) + raw[1:]
    return b64(raw)


plain = b'{"iss":"https://idp.test","sub":"alice","aud":"web"}'
vectors = []


def add(name, parts, valid, plaintext=plain):
    vectors.append({"name": name, "token": ".".join(parts), "valid": valid, "plaintext": plaintext.decode() if valid else ""})


for alg in OAEP:
    for enc in ENCS:
        add(f"{alg} {enc}", token(alg, enc, plain), True)
for enc in ENCS:
    add(f"empty plaintext {enc}", token("RSA-OAEP-256", enc, b""), True, b"")
    add(f"whole blocks {enc}", token("RSA-OAEP-256", enc, b"x" * 32), True, b"x" * 32)

for enc in ENCS:
    t = token("RSA-OAEP-256", enc, plain)
    add(f"changed ciphertext {enc}", t[:3] + [flip(t[3]), t[4]], False)
    add(f"changed tag {enc}", t[:4] + [flip(t[4])], False)
    add(f"changed IV {enc}", t[:2] + [flip(t[2])] + t[3:], False)
    add(f"truncated tag {enc}", t[:4] + [b64(base64.urlsafe_b64decode(t[4] + "==")[:8])], False)
    # The same parts under another protected header: the AAD differs.
    other_hdr = b64(json.dumps({"alg": "RSA-OAEP-256", "enc": enc, "cty": "JWT", "kid": "enc-2"}, separators=(",", ":")).encode())
    add(f"changed protected header {enc}", [other_hdr] + t[1:], False)
    add(f"other recipient {enc}", token("RSA-OAEP-256", enc, plain, to=other), False)

add("RSA1_5", token("RSA1_5", "A256GCM", plain, header={"alg": "RSA1_5", "enc": "A256GCM"}), False)
add("dir", token("dir", "A256GCM", plain, header={"alg": "dir", "enc": "A256GCM"}), False)
add("A192GCM", token("RSA-OAEP-256", "A192GCM", plain, header={"alg": "RSA-OAEP-256", "enc": "A192GCM"}, cek=os.urandom(32)), False)
add("content key too short for A256GCM", token("RSA-OAEP-256", "A256GCM", plain, header={"alg": "RSA-OAEP-256", "enc": "A256GCM"}, cek=os.urandom(16)), False)
add("four parts", token("RSA-OAEP-256", "A128GCM", plain)[:4], False)
for enc in ("A128CBC-HS256", "A256CBC-HS512"):
    # A correct tag over a ciphertext whose padding is wrong (last byte 0,
    # then 17): the MAC passes, the padding check must still refuse.
    add(f"bad padding under a good tag {enc}", token("RSA-OAEP-256", enc, plain, pad=lambda d: d + b"\x00" * (16 - len(d) % 16)), False)
    add(f"padding over a block {enc}", token("RSA-OAEP-256", enc, b"y" * 16, pad=lambda d: d[:-1] + bytes([17])), False)

pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
with open(os.path.join(out, "jwe_vectors.json"), "w") as f:
    json.dump({"key": pem, "vectors": vectors}, f, indent=1)
    f.write("\n")
print(len(vectors), "vectors")
