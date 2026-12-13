"""Generate independently signed SAML test vectors with lxml (libxml2 C14N)
and the `cryptography` package. Run: python3 gen_vectors.py <outdir>

Each vector exercises a different canonicalization or formatting feature that
real SPs produce. The Go verifier must accept all of them. The encrypted_ids
vectors are signed LogoutRequests whose EncryptedID is encrypted to a test
IdP key (written to the file); the Go decryptor must decrypt the good ones
and refuse the altered and rsa-1_5 ones. The soap vectors are signed
LogoutRequests inside SOAP 1.1 envelopes (SAML SOAP binding); the signature
is on the Body's element, and the envelope declares namespaces of its own."""
import base64, copy, datetime, hashlib, json, os, sys
from lxml import etree
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

out = sys.argv[1]
DS = "http://www.w3.org/2000/09/xmldsig#"
ALG = {
    "exc": "http://www.w3.org/2001/10/xml-exc-c14n#",
    "exc-c": "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "inc": "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "rsa-sha256": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "rsa-sha1": "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    "ecdsa-sha256": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "sha256": "http://www.w3.org/2001/04/xmlenc#sha256",
    "sha1": "http://www.w3.org/2000/09/xmldsig#sha1",
}

def make_cert(key, cn):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    algo = hashes.SHA256()
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=3650)).sign(key, algo))
    return c.public_bytes(serialization.Encoding.PEM).decode()

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
certs = {"rsa": make_cert(rsa_key, "sp-rsa"), "ec": make_cert(ec_key, "sp-ec")}

def c14n(el, alg, prefixes, comments):
    return etree.tostring(el, method="c14n", exclusive=alg.startswith("exc"),
                          with_comments=comments, inclusive_ns_prefixes=prefixes or None)

def remove_keep_tail(el):
    parent, tail, prev = el.getparent(), el.tail or "", el.getprevious()
    if prev is not None:
        prev.tail = (prev.tail or "") + tail
    else:
        parent.text = (parent.text or "") + tail
    parent.remove(el)

def sign(xml, keytype, sig_alg, dig_alg, ref_c14n, si_c14n, ref_prefixes=None, si_prefixes=None):
    root = etree.fromstring(xml)
    sig = root.find("{%s}Signature" % DS)
    cp = copy.deepcopy(root)
    remove_keep_tail(cp.find("{%s}Signature" % DS))
    h = hashlib.sha256 if dig_alg == "sha256" else hashlib.sha1
    sig.find(".//{%s}DigestValue" % DS).text = base64.b64encode(h(c14n(cp, ref_c14n, ref_prefixes, False)).digest()).decode()
    si = sig.find("{%s}SignedInfo" % DS)
    data = c14n(si, si_c14n, si_prefixes, si_c14n.endswith("-c"))
    if keytype == "rsa":
        hh = hashes.SHA256() if sig_alg == "rsa-sha256" else hashes.SHA1()
        sv = rsa_key.sign(data, padding.PKCS1v15(), hh)
    else:
        r, s = decode_dss_signature(ec_key.sign(data, ec.ECDSA(hashes.SHA256())))
        sv = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    sig.find("{%s}SignatureValue" % DS).text = base64.b64encode(sv).decode()
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8").decode()

def tmpl(ds_prefix, ref_c14n, si_c14n, sig_alg, dig_alg, ref_id, ref_prefixes=None, si_prefixes=None, si_comment=False, declare_ds=True):
    p = ds_prefix + ":" if ds_prefix else ""
    decl = ""
    if declare_ds:
        decl = ' xmlns%s="%s"' % ((":" + ds_prefix) if ds_prefix else "", DS)
    inc = lambda pl: ('<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="%s"/>' % pl) if pl else ""
    return f"""<{p}Signature{decl}>
    <{p}SignedInfo>{"<!-- signed comment -->" if si_comment else ""}
      <{p}CanonicalizationMethod Algorithm="{ALG[si_c14n]}">{inc(si_prefixes)}</{p}CanonicalizationMethod>
      <{p}SignatureMethod Algorithm="{ALG[sig_alg]}"/>
      <{p}Reference URI="#{ref_id}">
        <{p}Transforms>
          <{p}Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <{p}Transform Algorithm="{ALG[ref_c14n]}">{inc(ref_prefixes)}</{p}Transform>
        </{p}Transforms>
        <{p}DigestMethod Algorithm="{ALG[dig_alg]}"/>
        <{p}DigestValue></{p}DigestValue>
      </{p}Reference>
    </{p}SignedInfo>
    <{p}SignatureValue></{p}SignatureValue>
  </{p}Signature>"""

vectors = []
def add(name, keytype, xml):
    vectors.append({"name": name, "key": keytype, "xml": xml})

# 1. Pretty-printed AuthnRequest, exc-c14n, unused namespace and a comment.
t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", "_a1")
add("authn_exc_pretty", "rsa", sign(f"""<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="http://sp.test/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>http://sp.test/metadata</saml:Issuer>
  {t}
  <!-- a comment the digest must ignore -->
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>
</samlp:AuthnRequest>""", "rsa", "rsa-sha256", "sha256", "exc", "exc"))

# 2. Default namespace for protocol elements + InclusiveNamespaces PrefixList.
t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", "_l2", ref_prefixes="xs", si_prefixes="xs")
add("logout_default_ns_prefixlist", "rsa", sign(f"""<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="_l2" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">http://sp.test/metadata</Issuer>{t}<NameID xmlns="urn:oasis:names:tc:SAML:2.0:assertion" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">a&amp;b@x.test</NameID><SessionIndex><![CDATA[_s<1>]]></SessionIndex></LogoutRequest>""",
    "rsa", "rsa-sha256", "sha256", "exc", "exc", ["xs"], ["xs"]))

# 3. Inclusive C14N 1.0 with RSA-SHA1/SHA1; ds declared on the root, so
#    SignedInfo inherits namespaces from non-output ancestors.
t = tmpl("ds", "inc", "inc", "rsa-sha1", "sha1", "_r3", declare_ds=False)
add("logoutresp_inclusive_sha1", "rsa", sign(f"""<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="{DS}" xmlns:unused="urn:x-unused" ID="_r3" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="_req">
  <saml:Issuer>http://sp.test/metadata</saml:Issuer>
  {t}
  <samlp:Status xml:lang="en"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
</samlp:LogoutResponse>""", "rsa", "rsa-sha1", "sha1", "inc", "inc"))

# 4. ECDSA P-256 + exc-c14n#WithComments on SignedInfo containing a comment.
t = tmpl("ds", "exc", "exc-c", "ecdsa-sha256", "sha256", "_e4", si_comment=True)
add("authn_ecdsa_withcomments", "ec", sign(f"""<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_e4" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">http://sp.test/metadata</saml:Issuer>{t}</samlp:AuthnRequest>""",
    "ec", "ecdsa-sha256", "sha256", "exc", "exc-c"))

# 5. .NET/ADFS style: Signature uses the default namespace.
t = tmpl("", "exc", "exc", "rsa-sha256", "sha256", "_d5")
add("authn_ds_default_ns", "rsa", sign(f"""<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_d5" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" ForceAuthn="true">
	<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">http://sp.test/metadata</saml:Issuer>
	{t}
	<samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://refeds.org/profile/mfa</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>
</samlp:AuthnRequest>""", "rsa", "rsa-sha256", "sha256", "exc", "exc"))

# 6. Attribute values wrapped onto several lines, in the signed content and in
#    SignedInfo. XML reads a literal tab or line break inside an attribute
#    value as a space (CR LF as one), and that is the form the sender signs.
#    lxml writes the values back with spaces, so the literal characters are
#    put into the serialized message afterwards; the assertion below proves
#    libxml2 canonicalizes both forms to the same bytes.
t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", "_w6").replace("<ds:SignedInfo>", '<ds:SignedInfo Id="signed  info">')
flat = sign(f"""<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_w6" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" ProviderName="Wrapped  SP name" AssertionConsumerServiceURL="http://sp.test/acs">
  <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">http://sp.test/metadata</saml:Issuer>
  {t}
</samlp:AuthnRequest>""", "rsa", "rsa-sha256", "sha256", "exc", "exc")
wrapped = flat
for spaces, literal in [('ProviderName="Wrapped  SP name"', 'ProviderName="Wrapped\n\tSP\r\nname"'),
                        ('Id="signed  info"', 'Id="signed\n\tinfo"')]:
    assert wrapped.count(spaces) == 1, spaces
    wrapped = wrapped.replace(spaces, literal)
both = [etree.fromstring(x.encode()) for x in (flat, wrapped)]
assert c14n(both[0], "exc", None, False) == c14n(both[1], "exc", None, False)
assert "\n\tSP\r\nname" in wrapped and "signed\n\tinfo" in wrapped
add("authn_literal_whitespace_in_attributes", "rsa", wrapped)

# ---- EncryptedID in LogoutRequests, encrypted to the IdP ----
# A test-only IdP key pair (it protects nothing): the SP encrypts the NameID
# to its certificate with `cryptography`, places the EncryptedKey inside
# EncryptedData/KeyInfo or next to EncryptedData, and signs the request.
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
idp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
idp_key_pem = idp_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()
METHODS = {"aes128-gcm": (XENC11 + "aes128-gcm", 16), "aes256-gcm": (XENC11 + "aes256-gcm", 32),
           "aes128-cbc": (XENC + "aes128-cbc", 16), "aes256-cbc": (XENC + "aes256-cbc", 32)}

def encrypt_content(method, key, plaintext):
    if method.endswith("gcm"):
        iv = secrets.token_bytes(12)
        return iv + AESGCM(key).encrypt(iv, plaintext, None)
    # XML Encryption padding: arbitrary bytes, the last one the pad length.
    pad = 16 - len(plaintext) % 16
    padded = plaintext + secrets.token_bytes(pad - 1) + bytes([pad])
    iv = secrets.token_bytes(16)
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + e.update(padded) + e.finalize()

def encrypted_id(nameid_xml, method, transport, placement, alter=False, default_ns=False):
    uri, n = METHODS[method]
    key = secrets.token_bytes(n)
    ct = bytearray(encrypt_content(method, key, nameid_xml.encode()))
    if alter:
        ct[len(ct) // 2] ^= 0x01
    if transport == "mgf1p":
        tr = XENC + "rsa-oaep-mgf1p"
        wrapped = idp_key.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
        params = f'<ds:DigestMethod xmlns:ds="{DS}" Algorithm="{ALG["sha1"]}"/>'
    elif transport == "oaep11":  # SHA-256 digest, MGF left at its default (MGF1-SHA1)
        tr = XENC11 + "rsa-oaep"
        wrapped = idp_key.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None))
        params = f'<ds:DigestMethod xmlns:ds="{DS}" Algorithm="{ALG["sha256"]}"/>'
    elif transport == "oaep11-mgf256":
        tr = XENC11 + "rsa-oaep"
        wrapped = idp_key.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        params = (f'<ds:DigestMethod xmlns:ds="{DS}" Algorithm="{ALG["sha256"]}"/>'
                  f'<xenc11:MGF xmlns:xenc11="{XENC11}" Algorithm="{XENC11}mgf1sha256"/>')
    elif transport == "rsa-1_5":
        tr = XENC + "rsa-1_5"
        wrapped = idp_key.public_key().encrypt(key, padding.PKCS1v15())
        params = ""
    p = "" if default_ns else "xenc:"
    ns = f' xmlns="{XENC}"' if default_ns else f' xmlns:xenc="{XENC}"'
    ek = (f'<{p}EncryptedKey{ns}><{p}EncryptionMethod Algorithm="{tr}">{params}</{p}EncryptionMethod>'
          f'<{p}CipherData><{p}CipherValue>{base64.encodebytes(wrapped).decode()}</{p}CipherValue></{p}CipherData></{p}EncryptedKey>')
    keyinfo = f'<ds:KeyInfo xmlns:ds="{DS}">{ek}</ds:KeyInfo>' if placement == "inline" else ""
    data = (f'<{p}EncryptedData{ns} Type="{XENC}Element"><{p}EncryptionMethod Algorithm="{uri}"/>{keyinfo}'
            f'<{p}CipherData><{p}CipherValue>{base64.b64encode(bytes(ct)).decode()}</{p}CipherValue></{p}CipherData></{p}EncryptedData>')
    sibling = ("\n    " + ek) if placement == "sibling" else ""
    return f"<saml:EncryptedID>\n    {data}{sibling}\n  </saml:EncryptedID>"

encrypted_ids = []
def add_encid(name, method, transport, placement, expect, nameid="carol@x.test", fmt="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", **kw):
    nid = f'<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="{fmt}">{nameid}</saml:NameID>'
    rid = "_x" + secrets.token_hex(8)
    t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", rid)
    xml = sign(f"""<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{rid}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
  <saml:Issuer>http://sp.test/metadata</saml:Issuer>
  {t}
  {encrypted_id(nid, method, transport, placement, **kw)}
  <samlp:SessionIndex>_s9</samlp:SessionIndex>
</samlp:LogoutRequest>""", "rsa", "rsa-sha256", "sha256", "exc", "exc")
    encrypted_ids.append({"name": name, "xml": xml, "expect": expect, "nameid": nameid, "format": fmt})

for i, (method, transport) in enumerate([(m, t) for m in METHODS for t in ("mgf1p", "oaep11")]):
    for placement in ("inline", "sibling"):
        add_encid(f"{method}_{transport}_{placement}", method, transport, placement, "ok")
add_encid("aes256-gcm_oaep11-mgf256_inline", "aes256-gcm", "oaep11-mgf256", "inline", "ok")
add_encid("aes128-cbc_mgf1p_sibling_default_ns", "aes128-cbc", "mgf1p", "sibling", "ok", default_ns=True,
          nameid="u-42", fmt="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
add_encid("aes256-gcm_mgf1p_inline_altered", "aes256-gcm", "mgf1p", "inline", "decrypt", alter=True)
add_encid("aes256-cbc_oaep11_sibling_altered", "aes256-cbc", "oaep11", "sibling", "decrypt", alter=True)
add_encid("aes256-gcm_rsa-1_5_inline", "aes256-gcm", "rsa-1_5", "inline", "algorithm")

# ---- LogoutRequests in SOAP envelopes (SAML SOAP binding) ----
# The signature is enveloped in the LogoutRequest, which is the Body's
# element, not the document root. It is computed in place, inside the
# envelope, so the canonical forms are those of an element with ancestors:
# with inclusive C14N the Envelope's namespace declarations are part of it.
SOAP = "http://schemas.xmlsoap.org/soap/envelope/"

def sign_soap(xml, sig_alg, dig_alg, ref_c14n, si_c14n, ref_prefixes=None, si_prefixes=None):
    root = etree.fromstring(xml)
    el = [c for c in root.find("{%s}Body" % SOAP) if isinstance(c.tag, str)][0]
    sig = el.find("{%s}Signature" % DS)
    cp = copy.deepcopy(root)
    cp_el = [c for c in cp.find("{%s}Body" % SOAP) if isinstance(c.tag, str)][0]
    remove_keep_tail(cp_el.find("{%s}Signature" % DS))
    h = hashlib.sha256 if dig_alg == "sha256" else hashlib.sha1
    sig.find(".//{%s}DigestValue" % DS).text = base64.b64encode(h(c14n(cp_el, ref_c14n, ref_prefixes, False)).digest()).decode()
    data = c14n(sig.find("{%s}SignedInfo" % DS), si_c14n, si_prefixes, False)
    hh = hashes.SHA256() if sig_alg == "rsa-sha256" else hashes.SHA1()
    sig.find("{%s}SignatureValue" % DS).text = base64.b64encode(rsa_key.sign(data, padding.PKCS1v15(), hh)).decode()
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8").decode()

soap = []
def add_soap(name, xml, expect="ok"):
    soap.append({"name": name, "xml": xml, "expect": expect, "nameid": "alice@x.test", "session_index": "_s1"})

HEADER = """<SOAP-ENV:Header>
    <tr:Trace xmlns:tr="urn:x-trace">hop-1</tr:Trace>
    <tr:Hint xmlns:tr="urn:x-trace" SOAP-ENV:mustUnderstand="0">ignored</tr:Hint>
  </SOAP-ENV:Header>"""

# 1. Exclusive C14N, the request declaring its own namespaces, an envelope
#    with extra (unused) namespaces and a Header that need not be understood.
t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", "_soap1")
add_soap("soap_exc_own_namespaces", sign_soap(f"""<SOAP-ENV:Envelope xmlns:SOAP-ENV="{SOAP}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  {HEADER}
  <SOAP-ENV:Body>
    <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_soap1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="http://idp.test/saml/slo/soap">
      <saml:Issuer>http://sp.test/metadata</saml:Issuer>
      {t}
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@x.test</saml:NameID>
      <samlp:SessionIndex>_s1</samlp:SessionIndex>
    </samlp:LogoutRequest>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>""", "rsa-sha256", "sha256", "exc", "exc"))

# 2. Exclusive C14N with every namespace (ds too) declared only on the
#    Envelope, plus an InclusiveNamespaces PrefixList naming one of them.
t = tmpl("ds", "exc", "exc", "rsa-sha256", "sha256", "_soap2", ref_prefixes="xsd", si_prefixes="xsd", declare_ds=False)
add_soap("soap_exc_envelope_namespaces", sign_soap(f"""<soapenv:Envelope xmlns:soapenv="{SOAP}" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="{DS}" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soapenv:Body><samlp:LogoutRequest ID="_soap2" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>http://sp.test/metadata</saml:Issuer>{t}<saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>_s1</samlp:SessionIndex></samlp:LogoutRequest></soapenv:Body></soapenv:Envelope>""",
    "rsa-sha256", "sha256", "exc", "exc", ["xsd"], ["xsd"]))

# 3. Inclusive C14N 1.0 (RSA-SHA1/SHA1): the Envelope's declarations, used
#    or not, are inherited into the canonical form of the LogoutRequest and
#    of SignedInfo.
t = tmpl("ds", "inc", "inc", "rsa-sha1", "sha1", "_soap3", declare_ds=False)
add_soap("soap_inclusive_inherited_namespaces", sign_soap(f"""<SOAP-ENV:Envelope xmlns:SOAP-ENV="{SOAP}" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="{DS}" xmlns:unused="urn:x-unused">
  {HEADER}
  <SOAP-ENV:Body>
    <samlp:LogoutRequest ID="_soap3" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
      <saml:Issuer>http://sp.test/metadata</saml:Issuer>
      {t}
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@x.test</saml:NameID>
      <samlp:SessionIndex>_s1</samlp:SessionIndex>
    </samlp:LogoutRequest>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>""", "rsa-sha1", "sha1", "inc", "inc"))

_el = etree.fromstring(soap[-1]["xml"].encode()).find("{%s}Body/{urn:oasis:names:tc:SAML:2.0:protocol}LogoutRequest" % SOAP)
assert b'xmlns:unused="urn:x-unused"' in c14n(_el, "inc", None, False)  # inherited, as intended
assert b"xmlns:unused" not in c14n(_el, "exc", None, False)

# 4. A copy of each with the NameID changed after signing: must fail.
for v in list(soap):
    assert v["xml"].count(">alice@x.test<") == 1
    add_soap(v["name"] + "_tampered", v["xml"].replace(">alice@x.test<", ">mallory@x.test<"), "tampered")

os.makedirs(out, exist_ok=True)
json.dump({"certs": certs, "vectors": vectors, "idp_key": idp_key_pem, "encrypted_ids": encrypted_ids, "soap": soap},
          open(os.path.join(out, "vectors.json"), "w"), indent=1)
print("wrote", len(vectors), "vectors,", len(encrypted_ids), "encrypted-ID vectors and", len(soap), "SOAP vectors")
