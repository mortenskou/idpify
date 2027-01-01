"""Independent cross-checks for idpify's hand-written crypto/formats.

Verifies output produced by the Go tests with independent implementations:
  * SAML signatures   -> lxml (libxml2) exclusive C14N + `cryptography`
  * SAML encryption   -> `cryptography` RSA-OAEP + AES-GCM/CBC as declared, then inner signature
  * Encrypted IDs     -> EncryptedID / EncryptedAttribute decrypted the same way, signature over the encrypted form
  * Key rotation      -> assertion checked with the first certificate of the metadata
  * SOAP logout       -> SOAP 1.1 envelopes parsed with lxml, the signed LogoutRequest /
                         LogoutResponse in the Body verified with the metadata certificate
  * JWT algorithms    -> keys rebuilt from the JWKS with `cryptography`; RS256 (PKCS#1 v1.5),
                         PS256 (PSS, MGF1-SHA256, salt 32) and ES256 (raw r||s turned into DER);
                         the server's tokens and its alg_none, alg_hs256 (HMAC keyed with a PEM
                         built here from n and e) and wrong_alg fault tokens; HS256 ID and logout
                         tokens and the alg_hs256_secret fault, HMAC keyed with the client secret
  * Keycloak profile  -> a realm-issued SAML Response checked as above, with the realm URL as
                         Issuer; its access and ID tokens with the JWKS; its HS512 refresh token
                         with Python's hmac and the key the test wrote out
  * QR codes          -> OpenCV QRCodeDetector

Usage (from the repo root):  sh tools/crosscheck/run.sh
Requires: python3 with lxml, cryptography, opencv-python (cv2), numpy.
"""
import base64, copy, glob, hashlib, hmac, json, os, re, sys
from lxml import etree
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DS = "http://www.w3.org/2000/09/xmldsig#"
XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
failures = 0


def report(name, ok, detail=""):
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  ' + detail) if detail else ''}")
    if not ok:
        failures += 1


def c14n(el):
    return etree.tostring(el, method="c14n", exclusive=True, with_comments=False)


def verify_enveloped(el, pubkey):
    """Verify an enveloped RSA-SHA256 signature that is a direct child of el."""
    sig = el.find(f"{{{DS}}}Signature")
    if sig is None:
        return "no signature"
    ref = sig.find(f".//{{{DS}}}Reference").get("URI")[1:]
    if ref != el.get("ID"):
        return "reference does not point at element"
    cp = copy.deepcopy(el)
    cp.remove(cp.find(f"{{{DS}}}Signature"))
    import hashlib
    digest = base64.b64encode(hashlib.sha256(c14n(cp)).digest()).decode()
    if digest != sig.find(f".//{{{DS}}}DigestValue").text:
        return "digest mismatch"
    si = c14n(sig.find(f"{{{DS}}}SignedInfo"))
    sv = base64.b64decode(sig.find(f"{{{DS}}}SignatureValue").text)
    try:
        pubkey.verify(sv, si, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        return "bad signature"
    return "ok"


def idp_pubkey(xml_bytes):
    der = base64.b64decode(re.search(rb"<ds:X509Certificate>([^<]+)", xml_bytes).group(1))
    return x509.load_der_x509_certificate(der).public_key()


def check_signed_response(path, label):
    x = open(path, "rb").read()
    root = etree.fromstring(x)
    pub = idp_pubkey(x)
    if root.find(f"{{{DS}}}Signature") is not None:
        report(f"{label}: Response signature", verify_enveloped(root, pub) == "ok")
    a = root.find(f"{{{SAML}}}Assertion")
    report(f"{label}: Assertion signature", a is not None and verify_enveloped(a, pub) == "ok")
    tampered = etree.fromstring(x.replace(b"</saml:NameID>", b"x</saml:NameID>", 1))
    ta = tampered.find(f"{{{SAML}}}Assertion")
    report(f"{label}: tampering detected", verify_enveloped(ta, pub) != "ok")


HASHES = {
    "http://www.w3.org/2000/09/xmldsig#sha1": hashes.SHA1,
    "http://www.w3.org/2001/04/xmlenc#sha256": hashes.SHA256,
    XENC11 + "mgf1sha1": hashes.SHA1,
    XENC11 + "mgf1sha256": hashes.SHA256,
}
KEY_BYTES = {XENC + "aes128-cbc": 16, XENC + "aes256-cbc": 32, XENC11 + "aes128-gcm": 16, XENC11 + "aes256-gcm": 32}


def decrypt_element(wrapper, key):
    """Decrypt an EncryptedAssertion/EncryptedID/EncryptedAttribute with the
    algorithms it declares. The EncryptedKey may sit in EncryptedData's
    KeyInfo or next to EncryptedData. Returns (element, algorithms)."""
    data = wrapper.find(f"{{{XENC}}}EncryptedData")
    assert data.get("Type") == XENC + "Element", data.get("Type")
    method = data.find(f"{{{XENC}}}EncryptionMethod").get("Algorithm")
    eks = data.findall(f"{{{DS}}}KeyInfo/{{{XENC}}}EncryptedKey") + wrapper.findall(f"{{{XENC}}}EncryptedKey")
    assert len(eks) == 1, len(eks)
    km = eks[0].find(f"{{{XENC}}}EncryptionMethod")
    transport = km.get("Algorithm")
    dm = km.find(f"{{{DS}}}DigestMethod")
    digest = HASHES[dm.get("Algorithm")] if dm is not None else hashes.SHA1
    if transport == XENC + "rsa-oaep-mgf1p":
        mgf = hashes.SHA1
    elif transport == XENC11 + "rsa-oaep":
        m = km.find(f"{{{XENC11}}}MGF")
        mgf = HASHES[m.get("Algorithm")] if m is not None else hashes.SHA1
    else:
        raise ValueError("key transport " + transport)
    ek = base64.b64decode(eks[0].find(f"{{{XENC}}}CipherData/{{{XENC}}}CipherValue").text)
    aes = key.decrypt(ek, padding.OAEP(mgf=padding.MGF1(mgf()), algorithm=digest(), label=None))
    assert len(aes) == KEY_BYTES[method], (method, len(aes))
    raw = base64.b64decode(data.find(f"{{{XENC}}}CipherData/{{{XENC}}}CipherValue").text)
    if method.endswith("-gcm"):
        plain = AESGCM(aes).decrypt(raw[:12], raw[12:], None)
    else:
        d = Cipher(algorithms.AES(aes), modes.CBC(raw[:16])).decryptor()
        padded = d.update(raw[16:]) + d.finalize()
        plain = padded[:-padded[-1]]
    return etree.fromstring(plain), (method, transport)


def check_encrypted(path, keypath):
    x = open(path, "rb").read()
    root = etree.fromstring(x)
    pub = idp_pubkey(x)
    report("encrypted: Response signature", verify_enveloped(root, pub) == "ok")
    key = serialization.load_pem_private_key(open(keypath, "rb").read(), None)
    a, _ = decrypt_element(root.find(f"{{{SAML}}}EncryptedAssertion"), key)
    report("encrypted: decrypts to an Assertion", a.tag == f"{{{SAML}}}Assertion")
    report("encrypted: inner Assertion signature", verify_enveloped(a, pub) == "ok")


def check_encrypted_ids(encdir):
    """Responses whose NameID and attributes are encrypted, with and without
    assertion encryption, for every algorithm combination."""
    files = sorted(glob.glob(os.path.join(encdir, "ids-*.xml")))
    report("encrypted ids: responses generated", len(files) == 16, f"{len(files)} files")
    key = serialization.load_pem_private_key(open(os.path.join(encdir, "ids-sp.key"), "rb").read(), None)
    pub = x509.load_pem_x509_certificate(open(os.path.join(encdir, "ids-idp.crt"), "rb").read()).public_key()
    want = json.load(open(os.path.join(encdir, "ids-expected.json")))
    for f in files:
        label = "encrypted ids: " + os.path.basename(f)[4:-4]
        x = open(f, "rb").read()
        root = etree.fromstring(x)
        if root.find(f"{{{DS}}}Signature") is not None:
            report(label + ": Response signature", verify_enveloped(root, pub) == "ok")
        algs = set()
        a = root.find(f"{{{SAML}}}Assertion")
        if a is None:
            a, al = decrypt_element(root.find(f"{{{SAML}}}EncryptedAssertion"), key)
            algs.add(al)
        report(label + ": Assertion signature over the encrypted form", verify_enveloped(a, pub) == "ok")
        clear = a.findall(f".//{{{SAML}}}NameID") + a.findall(f".//{{{SAML}}}Attribute")
        report(label + ": no NameID or Attribute in the clear", not clear and b"alice@x.test" not in x)
        eid = a.findall(f"{{{SAML}}}Subject/{{{SAML}}}EncryptedID")
        ok = len(eid) == 1
        if ok:
            n, al = decrypt_element(eid[0], key)
            algs.add(al)
            ok = n.tag == f"{{{SAML}}}NameID" and n.text == want["nameid"] and n.get("Format") == want["nameid_format"]
        report(label + ": EncryptedID decrypts to the NameID", ok)
        got = {}
        encs = a.findall(f"{{{SAML}}}AttributeStatement/{{{SAML}}}EncryptedAttribute")
        for e in encs:
            at, al = decrypt_element(e, key)
            algs.add(al)
            if at.tag == f"{{{SAML}}}Attribute":
                got[at.get("Name")] = [v.text or "" for v in at.findall(f"{{{SAML}}}AttributeValue")]
        report(label + ": EncryptedAttributes decrypt to the attributes", len(encs) == len(want["attributes"]) and got == want["attributes"])
        report(label + ": one algorithm pair throughout", len(algs) == 1, " ".join(sorted(a.rsplit("#", 1)[1] for a in next(iter(algs)))))


MD = "urn:oasis:names:tc:SAML:2.0:metadata"


def check_rotation(rotdir):
    """After a key rotation the metadata lists two signing certificates; the
    assertion must verify with the first (current) and not the second."""
    md = etree.fromstring(open(os.path.join(rotdir, "metadata.xml"), "rb").read())
    certs = md.findall(f"{{{MD}}}IDPSSODescriptor/{{{MD}}}KeyDescriptor[@use='signing']/{{{DS}}}KeyInfo/{{{DS}}}X509Data/{{{DS}}}X509Certificate")
    report("rotation: metadata lists two signing certificates", len(certs) == 2)
    if len(certs) != 2:
        return
    keys = [x509.load_der_x509_certificate(base64.b64decode(c.text)).public_key() for c in certs]
    a = etree.fromstring(open(os.path.join(rotdir, "response.xml"), "rb").read()).find(f"{{{SAML}}}Assertion")
    report("rotation: assertion verifies with the first certificate", a is not None and verify_enveloped(a, keys[0]) == "ok")
    report("rotation: assertion does not verify with the second", a is not None and verify_enveloped(a, keys[1]) == "bad signature")
    # With signing.previous_keys 3 and two rotations: three certificates,
    # the assertion verifying with the first only.
    md = etree.fromstring(open(os.path.join(rotdir, "metadata3.xml"), "rb").read())
    certs = md.findall(f"{{{MD}}}IDPSSODescriptor/{{{MD}}}KeyDescriptor[@use='signing']/{{{DS}}}KeyInfo/{{{DS}}}X509Data/{{{DS}}}X509Certificate")
    report("rotation: metadata with previous_keys 3 lists three signing certificates", len(certs) == 3)
    keys = [x509.load_der_x509_certificate(base64.b64decode(c.text)).public_key() for c in certs]
    a = etree.fromstring(open(os.path.join(rotdir, "response3.xml"), "rb").read()).find(f"{{{SAML}}}Assertion")
    report("rotation: with three certificates the assertion verifies with the first only",
           a is not None and len(keys) == 3 and [verify_enveloped(a, k) for k in keys] == ["ok", "bad signature", "bad signature"])


SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"


def soap_body_element(x):
    """Parse a SOAP 1.1 envelope; return the single element in its Body,
    or a string saying what is wrong."""
    root = etree.fromstring(x, etree.XMLParser(resolve_entities=False, no_network=True))
    if root.tag != f"{{{SOAP}}}Envelope":
        return "root is " + root.tag
    kids = [c for c in root if isinstance(c.tag, str)]
    if [c.tag for c in kids] != [f"{{{SOAP}}}Body"]:
        return "Envelope children: " + ", ".join(c.tag for c in kids)
    body = kids[0]
    if (body.text or "").strip():
        return "text in Body"
    els = [c for c in body if isinstance(c.tag, str)]
    if len(els) != 1:
        return f"{len(els)} elements in Body"
    return els[0]


def check_soap(soapdir):
    """The SOAP LogoutRequest the IdP sent and its SOAP LogoutResponse:
    envelope structure, schema order, signature with the metadata's
    certificate, and that changing the NameID or the status breaks it."""
    md = etree.fromstring(open(os.path.join(soapdir, "metadata.xml"), "rb").read())
    idp = md.find(f"{{{MD}}}IDPSSODescriptor")
    der = base64.b64decode(idp.find(f"{{{MD}}}KeyDescriptor[@use='signing']/{{{DS}}}KeyInfo/{{{DS}}}X509Data/{{{DS}}}X509Certificate").text)
    pub = x509.load_der_x509_certificate(der).public_key()
    slo = [(e.get("Binding").rsplit(":", 1)[1], e.get("Location")) for e in idp.findall(f"{{{MD}}}SingleLogoutService")]
    report("soap: metadata lists Redirect, POST, then SOAP logout services",
           [b for b, _ in slo] == ["HTTP-Redirect", "HTTP-POST", "SOAP"] and slo[2][1] == slo[0][1] + "/soap", str(slo))
    for kind, tag, tamper in (
        ("request", "LogoutRequest", (b">alice@x.test</saml:NameID>", b">mallory@x.test</saml:NameID>")),
        ("response", "LogoutResponse", (SUCCESS.encode(), b"urn:oasis:names:tc:SAML:2.0:status:Responder")),
    ):
        x = open(os.path.join(soapdir, kind + ".xml"), "rb").read()
        el = soap_body_element(x)
        ok = not isinstance(el, str) and el.tag == f"{{{SAMLP}}}{tag}"
        report(f"soap {kind}: one {tag} in the Body of a SOAP 1.1 Envelope", ok, "" if ok else str(el if isinstance(el, str) else el.tag))
        if not ok:
            continue
        kids = [c.tag for c in el if isinstance(c.tag, str)]
        order = kids[:2] == [f"{{{SAML}}}Issuer", f"{{{DS}}}Signature"]
        if kind == "request":
            order = order and kids[2:] == [f"{{{SAML}}}NameID", f"{{{SAMLP}}}SessionIndex"] and el.get("Destination", "").startswith("http")
        else:
            st = el.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode")
            order = order and kids[2:] == [f"{{{SAMLP}}}Status"] and el.get("InResponseTo") and st is not None and st.get("Value") == SUCCESS
        report(f"soap {kind}: schema order and content", bool(order), " ".join(k.split("}")[1] for k in kids))
        report(f"soap {kind}: signature verifies with the metadata certificate", verify_enveloped(el, pub) == "ok")
        assert x.count(tamper[0]) == 1, (kind, tamper[0])
        bad = soap_body_element(x.replace(*tamper))
        report(f"soap {kind}: tampering detected", verify_enveloped(bad, pub) != "ok")


def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwk_public_key(k):
    """Rebuild a public key from a JWK's public members only."""
    if k["kty"] == "RSA":
        return rsa.RSAPublicNumbers(int.from_bytes(b64u(k["e"]), "big"), int.from_bytes(b64u(k["n"]), "big")).public_key()
    if k["kty"] == "OKP":
        assert k["crv"] == "Ed25519" and "y" not in k, k
        x = b64u(k["x"])
        assert len(x) == 32, k
        return ed25519.Ed25519PublicKey.from_public_bytes(x)
    assert k["kty"] == "EC" and k["crv"] in ("P-256", "P-384"), k
    curve, size = (ec.SECP256R1(), 32) if k["crv"] == "P-256" else (ec.SECP384R1(), 48)
    x, y = b64u(k["x"]), b64u(k["y"])
    assert len(x) == size and len(y) == size, k
    return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve).public_key()


def jws_verifies(token, alg, pub):
    """Verify a compact JWS with alg and pub, as a standard verifier does."""
    h, p, s = token.split(".")
    data, sig = (h + "." + p).encode(), b64u(s)
    try:
        if alg in ("RS256", "RS384", "RS512"):
            if not isinstance(pub, rsa.RSAPublicKey):
                return False
            pub.verify(sig, data, padding.PKCS1v15(), {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}[alg])
        elif alg == "PS256":
            pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        elif alg in ("ES256", "ES384"):
            size, curve, h = (32, "secp256r1", hashes.SHA256()) if alg == "ES256" else (48, "secp384r1", hashes.SHA384())
            if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != curve or len(sig) != 2 * size:
                return False
            der = encode_dss_signature(int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big"))
            pub.verify(der, data, ec.ECDSA(h))
        elif alg == "EdDSA":
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                return False
            pub.verify(sig, data)
        else:
            return False
        return True
    except (InvalidSignature, TypeError, AttributeError):
        return False


ALL_ALGS = ("RS256", "PS256", "ES256", "RS384", "RS512", "ES384", "EdDSA")


def half_hash(alg, value):
    """OIDC at_hash for an ID token signed with alg: SHA-384 for RS384 and
    ES384, SHA-512 for RS512 and EdDSA (Ed25519), else SHA-256."""
    h = {"RS384": hashlib.sha384, "ES384": hashlib.sha384, "RS512": hashlib.sha512, "EdDSA": hashlib.sha512}.get(alg, hashlib.sha256)
    d = h(value.encode()).digest()
    return base64.urlsafe_b64encode(d[:len(d) // 2]).rstrip(b"=").decode()


def flip(token):
    h, p, s = token.split(".")
    sig = bytearray(b64u(s))
    sig[len(sig) // 2] ^= 1
    return h + "." + p + "." + base64.urlsafe_b64encode(bytes(sig)).rstrip(b"=").decode()


def jws_header(token):
    return json.loads(b64u(token.split(".")[0]))


def check_jwt_algs(jwtdir):
    """Tokens signed with every algorithm verify with the key their kid
    names, rebuilt from the JWKS, under the JWK's alg; and not under another
    algorithm, nor with one signature bit changed."""
    keys = json.load(open(os.path.join(jwtdir, "jwks.json")))["keys"]
    report("jwt: JWKS has keys of all seven algorithms", sorted({k["alg"] for k in keys}) == sorted(ALL_ALGS),
           " ".join(k["alg"] for k in keys))
    report("jwt: no private members in the JWKS", all(not ({"d", "p", "q", "dp", "dq", "qi", "k"} & set(k)) for k in keys))
    by_kid = {k["kid"]: k for k in keys}
    toks = json.load(open(os.path.join(jwtdir, "tokens.json")))
    for i, t in enumerate(toks):
        h = jws_header(t["Token"])
        k = by_kid.get(h.get("kid"))
        ok = k is not None and h["alg"] == t["Alg"] == k["alg"] and jws_verifies(t["Token"], h["alg"], jwk_public_key(k))
        label = f"jwt: {t['Alg']} token {i}{' (r or s padded)' if t.get('padded') else ''} verifies with its JWKS key"
        report(label, ok)
        other = {"RS256": "PS256", "PS256": "RS256", "ES256": "RS256", "RS384": "RS512", "RS512": "RS384",
                 "ES384": "ES256", "EdDSA": "ES256"}[t["Alg"]]
        if k is not None:
            report(f"jwt: {t['Alg']} token {i} does not verify as {other}", not jws_verifies(t["Token"], other, jwk_public_key(k)))
            report(f"jwt: {t['Alg']} token {i} with one signature bit changed does not verify", not jws_verifies(flip(t["Token"]), t["Alg"], jwk_public_key(k)))
    for alg, size in (("ES256", 32), ("ES384", 48)):
        padded = [t for t in toks if t.get("padded") and t["Alg"] == alg]
        report(f"jwt: an {alg} signature with a leading zero byte was checked", len(padded) > 0 and all(
            (lambda s: s[0] == 0 or s[size] == 0)(b64u(t["Token"].split(".")[2])) for t in padded))


def check_jarm(sdir):
    """JARM authorization responses: each verifies under its alg with the
    published key its kid names, with iss, aud, a future exp, the state and a
    code; the jarm_bad_signature and jarm_alg_none ones verify with no key."""
    keys = json.load(open(os.path.join(sdir, "jwks.json")))["keys"]
    by_kid = {k["kid"]: k for k in keys}
    toks = json.load(open(os.path.join(sdir, "jarm.json")))
    report("jarm: responses written", len(toks) == 5, str(len(toks)))
    now = __import__("time").time()
    for t in toks:
        tok, h = t["Token"], jws_header(t["Token"])
        claims = json.loads(b64u(tok.split(".")[1]))
        label = f"jarm: {t['Client']} {t['Alg']}{' fault ' + t['Fault'] if t['Fault'] else ''}"
        if not t["Fault"]:
            k = by_kid.get(h.get("kid"))
            report(f"{label}: verifies with its JWKS key",
                   k is not None and h["alg"] == t["Alg"] == k["alg"] and jws_verifies(tok, h["alg"], jwk_public_key(k)))
            report(f"{label}: iss, aud, exp, state and code",
                   claims.get("iss") == t["Issuer"] and claims.get("aud") == t["Client"] and claims.get("exp", 0) > now
                   and claims.get("state") == "s1" and bool(claims.get("code")))
            report(f"{label}: with one signature bit changed it does not verify",
                   k is not None and not jws_verifies(flip(tok), h["alg"], jwk_public_key(k)))
        else:
            report(f"{label}: verifies with no published key",
                   not any(jws_verifies(tok, a, jwk_public_key(x)) for x in keys for a in ALL_ALGS))
            if t["Fault"] == "jarm_alg_none":
                report(f"{label}: alg none and an empty signature", h.get("alg") == "none" and tok.endswith("."))


def jwe_decrypt(token, priv):
    """Decrypt a compact JWE (RSA-OAEP / RSA-OAEP-256 with A128CBC-HS256,
    A256CBC-HS512, A128GCM or A256GCM) as RFC 7516 and 7518 say, with
    cryptography's primitives only. Returns the plaintext or None."""
    from cryptography.hazmat.primitives import hmac as chmac, padding as spadding
    parts = token.split(".")
    if len(parts) != 5:
        return None
    h = json.loads(b64u(parts[0]))
    oaep_hash = {"RSA-OAEP": hashes.SHA1(), "RSA-OAEP-256": hashes.SHA256()}[h["alg"]]
    try:
        cek = priv.decrypt(b64u(parts[1]), padding.OAEP(mgf=padding.MGF1(oaep_hash), algorithm=oaep_hash, label=None))
    except ValueError:
        return None
    iv, ct, tag, aad = b64u(parts[2]), b64u(parts[3]), b64u(parts[4]), parts[0].encode()
    enc = h["enc"]
    try:
        if enc in ("A128GCM", "A256GCM"):
            assert len(cek) == {"A128GCM": 16, "A256GCM": 32}[enc] and len(iv) == 12
            return AESGCM(cek).decrypt(iv, ct + tag, aad)
        size, hsh = {"A128CBC-HS256": (32, hashes.SHA256()), "A256CBC-HS512": (64, hashes.SHA512())}[enc]
        assert len(cek) == size and len(iv) == 16
        mac_key, enc_key = cek[:size // 2], cek[size // 2:]
        m = chmac.HMAC(mac_key, hsh)
        m.update(aad + iv + ct + (len(aad) * 8).to_bytes(8, "big"))
        if not hmac.compare_digest(m.finalize()[:size // 2], tag):
            return None
        d = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
        padded = d.update(ct) + d.finalize()
        u = spadding.PKCS7(128).unpadder()
        return u.update(padded) + u.finalize()
    except Exception:
        return None


def check_jwe(jdir):
    """Encrypted ID tokens (every alg and enc) decrypt with the client's
    private key to an ID token that verifies with the published key; a
    changed ciphertext or tag byte does not decrypt; the id_token_wrong_key
    token does not decrypt; signed userinfo verifies with its published key."""
    files = sorted(glob.glob(os.path.join(jdir, "*.json")))
    names = [os.path.basename(f)[:-5] for f in files]
    report("jwe: artifacts written", len([n for n in names if n not in ("userinfo", "wrong_key")]) == 8 and "userinfo" in names and "wrong_key" in names, str(names))
    for f, name in zip(files, names):
        a = json.load(open(f))
        by_kid = {k["kid"]: k for k in a["jwks"]["keys"]}
        if name == "userinfo":
            h = jws_header(a["token"])
            k = by_kid.get(h.get("kid"))
            claims = json.loads(b64u(a["token"].split(".")[1]))
            report("jwe: signed userinfo verifies with its published key",
                   k is not None and h["alg"] == k["alg"] and jws_verifies(a["token"], h["alg"], jwk_public_key(k))
                   and claims.get("aud") == a["aud"] and bool(claims.get("iss")) and bool(claims.get("sub")))
            continue
        priv = serialization.load_pem_private_key(a["key"].encode(), None)
        tok = a["token"]
        hdr = json.loads(b64u(tok.split(".")[0]))
        inner = jwe_decrypt(tok, priv)
        if name == "wrong_key":
            report("jwe: id_token_wrong_key does not decrypt with the client's key", inner is None and hdr.get("cty") == "JWT")
            continue
        ok = inner is not None
        if ok:
            inner = inner.decode()
            h = jws_header(inner)
            k = by_kid.get(h.get("kid"))
            claims = json.loads(b64u(inner.split(".")[1]))
            ok = k is not None and jws_verifies(inner, h["alg"], jwk_public_key(k)) and claims.get("aud") == a["aud"]
        report(f"jwe {hdr['alg']} {hdr['enc']}: decrypts to an ID token that verifies (cty {hdr.get('cty')})", ok and hdr.get("cty") == "JWT")
        parts = tok.split(".")
        for i, what in ((3, "ciphertext"), (4, "tag")):
            b = bytearray(b64u(parts[i]))
            b[len(b) // 2] ^= 1
            p = list(parts)
            p[i] = base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode()
            report(f"jwe {hdr['alg']} {hdr['enc']}: a changed {what} byte does not decrypt", jwe_decrypt(".".join(p), priv) is None)


def check_jwt_server(sdir):
    """Tokens issued by the server with every algorithm enabled, and the
    algorithm fault tokens: each is checked the way an app's verifier sees it.
    The ID tokens' at_hash is checked with the hash of their algorithm."""
    keys = json.load(open(os.path.join(sdir, "jwks.json")))["keys"]
    by_kid = {k["kid"]: k for k in keys}
    rs = next(k for k in keys if k["alg"] == "RS256")
    rs_pem = jwk_public_key(rs).public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    toks = json.load(open(os.path.join(sdir, "tokens.json")))
    report("jwt server: tokens written", len(toks) == 33, str(len(toks)))
    access = {(t["Client"], t["Fault"]): t["Token"] for t in toks if t["Name"] == "access_token"}
    for t in toks:
        tok, h = t["Token"], jws_header(t["Token"])
        label = f"jwt server: {t['Client']} {t['Name']}{' fault ' + t['Fault'] if t['Fault'] else ''}"
        k = by_kid.get(h.get("kid"))
        hs256 = t["Fault"] == "alg_hs256_secret" or (not t["Fault"] and t["client_alg"] == "HS256" and t["Name"] != "access_token")
        if hs256:
            # HMAC-SHA256 keyed with the client secret, with Python's hmac.
            hb, pb, sb = tok.split(".")
            mac = hmac.new(t["secret"].encode(), (hb + "." + pb).encode(), hashlib.sha256).digest()
            report(f"{label}: HS256 without a kid", h.get("alg") == "HS256" and "kid" not in h)
            report(f"{label}: HMAC keyed with the client secret matches", hmac.compare_digest(mac, b64u(sb)))
            report(f"{label}: verifies with no published key", not any(jws_verifies(tok, a, jwk_public_key(x)) for x in keys for a in ALL_ALGS))
        elif not t["Fault"]:
            report(f"{label}: {t['client_alg']} verifies with its JWKS key",
                   k is not None and h["alg"] == t["client_alg"] == k["alg"] and jws_verifies(tok, h["alg"], jwk_public_key(k)))
            report(f"{label}: with one signature bit changed it does not verify",
                   k is not None and not jws_verifies(flip(tok), h["alg"], jwk_public_key(k)))
            at = access.get((t["Client"], ""))
            if t["Name"] == "id_token" and at:
                claims = json.loads(b64u(tok.split(".")[1]))
                report(f"{label}: at_hash with the hash of {h['alg']}", claims.get("at_hash") == half_hash(h["alg"], at))
        elif t["Fault"] == "alg_none":
            report(f"{label}: alg none, no kid, empty signature", h.get("alg") == "none" and "kid" not in h and tok.endswith(".") and tok.count(".") == 2)
            report(f"{label}: verifies with no published key", not any(jws_verifies(tok, a, jwk_public_key(x)) for x in keys for a in ALL_ALGS))
        elif t["Fault"] == "alg_hs256":
            hb, pb, sb = tok.split(".")
            mac = hmac.new(rs_pem, (hb + "." + pb).encode(), hashlib.sha256).digest()
            report(f"{label}: HS256 under the RS256 kid", h.get("alg") == "HS256" and h.get("kid") == rs["kid"])
            report(f"{label}: HMAC keyed with the RS256 key's PEM matches", hmac.compare_digest(mac, b64u(sb)))
        elif t["Fault"] == "wrong_alg":
            ok = k is not None and h["alg"] != t["client_alg"] and jws_verifies(tok, h["alg"], jwk_public_key(k))
            report(f"{label}: {h.get('alg')} instead of {t['client_alg']}, validly signed by the published key {k and k['alg']}", ok)
            if k is not None and k["kty"] == "RSA" and h["alg"] != k["alg"]:
                report(f"{label}: does not verify with the JWK's own alg {k['alg']}", not jws_verifies(tok, k["alg"], jwk_public_key(k)))
    print("     rs256 PEM used as HMAC key: " + rs_pem.decode().splitlines()[1][:24] + "...")


def check_keycloak(kdir):
    """The Keycloak profile's artifacts: SAML from the realm, the realm's
    tokens with its JWKS, and the HS512 refresh token with its key."""
    meta = json.load(open(os.path.join(kdir, "tokens.json")))
    realm = meta["realm"]
    path = os.path.join(kdir, "response.xml")
    check_signed_response(path, "keycloak response")
    root = etree.fromstring(open(path, "rb").read())
    issuers = [e.text for e in root.iter(f"{{{SAML}}}Issuer")]
    report("keycloak response: Response and Assertion issued by the realm", issuers == [realm, realm], str(issuers))
    keys = {k["kid"]: k for k in json.load(open(os.path.join(kdir, "jwks.json")))["keys"]}
    for name in ("access_token", "id_token"):
        tok = meta[name]
        h = jws_header(tok)
        k = keys.get(h.get("kid"))
        claims = json.loads(b64u(tok.split(".")[1]))
        report(f"keycloak {name}: verifies with the realm's JWKS", k is not None and jws_verifies(tok, h["alg"], jwk_public_key(k)))
        report(f"keycloak {name}: iss is the realm", claims.get("iss") == realm)
    rt = meta["refresh_token"]
    hb, pb, sb = rt.split(".")
    mac = hmac.new(b64u(meta["refresh_key"]), (hb + "." + pb).encode(), hashlib.sha512).digest()
    report("keycloak refresh token: HS512 header", jws_header(rt) == {"alg": "HS512", "typ": "JWT"})
    report("keycloak refresh token: HMAC-SHA512 with the key matches", hmac.compare_digest(mac, b64u(sb)))
    claims = json.loads(b64u(pb))
    report("keycloak refresh token: typ Refresh, issued by the realm", claims.get("typ") == "Refresh" and claims.get("iss") == realm and claims.get("aud") == realm)
    report("keycloak refresh token: verifies with no published key", not any(jws_verifies(rt, a, jwk_public_key(x)) for x in keys.values() for a in ALL_ALGS))



def check_mtls(mdir):
    """Certificate-bound access tokens (RFC 8705): cnf.x5t#S256 is the
    base64url SHA-256 of the certificate's DER bytes, recomputed here."""
    cert = x509.load_pem_x509_certificate(open(os.path.join(mdir, "cert.pem"), "rb").read())
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
    want = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    keys = {k["kid"]: k for k in json.load(open(os.path.join(mdir, "jwks.json")))["keys"]}
    toks = json.load(open(os.path.join(mdir, "tokens.json")))
    for name, tok in toks.items():
        h = jws_header(tok)
        k = keys.get(h.get("kid"))
        report(f"mtls {name}: verifies with the JWKS", k is not None and jws_verifies(tok, h["alg"], jwk_public_key(k)))
    cnf = lambda name: json.loads(b64u(toks[name].split(".")[1])).get("cnf")
    report("mtls bound: cnf.x5t#S256 is the certificate's SHA-256", cnf("bound") == {"x5t#S256": want}, str(cnf("bound")))
    wrong = (cnf("wrong_x5t") or {}).get("x5t#S256", "")
    report("mtls_wrong_x5t: another 43-character thumbprint", len(wrong) == 43 and wrong != want, wrong)
    report("mtls_no_cnf: no cnf", cnf("no_cnf") is None)


def check_qr(qrdir):
    import cv2
    det = cv2.QRCodeDetector()
    files = sorted(glob.glob(os.path.join(qrdir, "s*.pbm")))
    report("qr: samples generated", len(files) > 0, f"{len(files)} files")
    for f in files:
        img = cv2.imread(f, cv2.IMREAD_GRAYSCALE)
        val, _, _ = det.detectAndDecode(img)
        want = open(f[:-4] + ".txt").read()
        report(f"qr: {os.path.basename(f)} decodes", val == want, f"{len(want)} bytes")


if __name__ == "__main__":
    out = sys.argv[1]
    check_signed_response(os.path.join(out, "unit.xml"), "unit response")
    check_signed_response(os.path.join(out, "e2e.xml"), "e2e response")
    # The AD FS profile's SAML Response from /adfs/ls/: signed, and issued
    # by the Federation Service Identifier.
    check_signed_response(os.path.join(out, "adfs.xml"), "adfs response")
    issuers = [e.text for e in etree.parse(os.path.join(out, "adfs.xml")).getroot().iter(f"{{{SAML}}}Issuer")]
    report("adfs response: issued by http://{host}/adfs/services/trust",
           len(issuers) == 2 and all(i.startswith("http://") and i.endswith("/adfs/services/trust") for i in issuers), str(issuers))
    check_encrypted(os.path.join(out, "enc", "resp.xml"), os.path.join(out, "enc", "sp.key"))
    check_encrypted_ids(os.path.join(out, "enc"))
    check_rotation(os.path.join(out, "rot"))
    check_soap(os.path.join(out, "soap"))
    check_jwt_algs(os.path.join(out, "jwt"))
    check_jwt_server(os.path.join(out, "jwt", "server"))
    check_jarm(os.path.join(out, "jwt", "server"))
    check_jwe(os.path.join(out, "jwt", "jwe"))
    check_keycloak(os.path.join(out, "jwt", "keycloak"))
    check_mtls(os.path.join(out, "jwt", "mtls"))
    check_qr(os.path.join(out, "qr"))
    print(f"\n{'all checks passed' if failures == 0 else f'{failures} check(s) FAILED'}")
    sys.exit(1 if failures else 0)
