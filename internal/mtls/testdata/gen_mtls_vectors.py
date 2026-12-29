"""Certificates for mutual TLS client authentication (RFC 8705), made with
Python's `cryptography`, an implementation independent of IdPify's.

For each certificate the vectors give its RFC 4514 subject string as
`cryptography` writes it (rfc4514_string), its subject alternative names,
and its x5t#S256 thumbprint (base64url SHA-256 of the DER). IdPify must
parse each subject string and match it to the certificate, find each SAN,
and compute the same thumbprint. Self-signed certificates also come as a
JWK with x5c, once with the certificate's own key and once with another
key (which must be refused). Run inside testdata:
python3 -I gen_mtls_vectors.py .
"""
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

out = sys.argv[1] if len(sys.argv) > 1 else "."
NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2120, 1, 1, tzinfo=datetime.timezone.utc)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def name(*rdns):
    return x509.Name([x509.RelativeDistinguishedName([x509.NameAttribute(o, v) for o, v in rdn]) for rdn in rdns])


ca_key = ec.generate_private_key(ec.SECP256R1())
ca_name = name([(NameOID.COMMON_NAME, "Vector CA")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
      .serial_number(1).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .sign(ca_key, hashes.SHA256()))


def leaf(subject, sans=(), serial=2):
    key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(key.public_key())
         .serial_number(serial).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(list(sans)), critical=False)
    return b.sign(ca_key, hashes.SHA256())


def sans_of(cert):
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return {}
    return {
        "dns": ext.get_values_for_type(x509.DNSName),
        "uri": ext.get_values_for_type(x509.UniformResourceIdentifier),
        "ip": [str(i) for i in ext.get_values_for_type(x509.IPAddress)],
        "email": ext.get_values_for_type(x509.RFC822Name),
    }


def vector(label, cert):
    der = cert.public_bytes(serialization.Encoding.DER)
    return {"name": label, "cert": base64.b64encode(der).decode(), "subject": cert.subject.rfc4514_string(),
            "sans": sans_of(cert), "x5t_s256": b64u(hashlib.sha256(der).digest())}


certs = [
    vector("plain", leaf(name([(NameOID.ORGANIZATION_NAME, "Example")], [(NameOID.COMMON_NAME, "svc")]))),
    vector("escapes", leaf(name([(NameOID.ORGANIZATION_NAME, 'Ex "quoted", Inc.')], [(NameOID.COMMON_NAME, "a+b;c<d>e\\f")]), serial=3)),
    vector("edge spaces and hash", leaf(name([(NameOID.COMMON_NAME, " #lead and trail ")]), serial=4)),
    vector("multi-valued", leaf(name([(NameOID.COUNTRY_NAME, "DK")], [(NameOID.COMMON_NAME, "svc"), (NameOID.USER_ID, "u-1")]), serial=5)),
    vector("many types", leaf(name([(NameOID.DOMAIN_COMPONENT, "test")], [(NameOID.DOMAIN_COMPONENT, "example")],
                                   [(NameOID.COUNTRY_NAME, "DK")], [(NameOID.STATE_OR_PROVINCE_NAME, "Hovedstaden")],
                                   [(NameOID.LOCALITY_NAME, "Copenhagen")], [(NameOID.STREET_ADDRESS, "1 Main St")],
                                   [(NameOID.ORGANIZATION_NAME, "Example")], [(NameOID.ORGANIZATIONAL_UNIT_NAME, "Payments")],
                                   [(NameOID.SERIAL_NUMBER, "42")], [(NameOID.EMAIL_ADDRESS, "svc@example.test")],
                                   [(NameOID.COMMON_NAME, "svc")]), serial=6)),
    vector("unicode", leaf(name([(NameOID.COMMON_NAME, "Ærø Økologi ✓")]), serial=7)),
    vector("other oid", leaf(name([(ObjectIdentifier("1.2.3.4.5"), "custom")], [(NameOID.COMMON_NAME, "svc")]), serial=8)),
    vector("sans", leaf(name([(NameOID.COMMON_NAME, "svc")]), sans=[
        x509.DNSName("a.example.test"), x509.DNSName("svc.example.test"),
        x509.UniformResourceIdentifier("spiffe://example.test/svc"),
        x509.IPAddress(ipaddress.ip_address("192.0.2.7")), x509.IPAddress(ipaddress.ip_address("2001:db8::7")),
        x509.RFC822Name("svc@example.test")], serial=9)),
]


def self_signed(key, cn):
    n = name([(NameOID.COMMON_NAME, cn)])
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key())
            .serial_number(10).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER).sign(key, hashes.SHA256()))


def jwk(pub, cert, kid):
    der = cert.public_bytes(serialization.Encoding.DER)
    nums = pub.public_numbers()
    if isinstance(pub, rsa.RSAPublicKey):
        n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
        k = {"kty": "RSA", "n": b64u(n), "e": b64u(nums.e.to_bytes(3, "big"))}
    else:
        k = {"kty": "EC", "crv": "P-256", "x": b64u(nums.x.to_bytes(32, "big")), "y": b64u(nums.y.to_bytes(32, "big"))}
    k.update({"kid": kid, "x5c": [base64.b64encode(der).decode()]})
    return k


ec_key = ec.generate_private_key(ec.SECP256R1())
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_cert, rsa_cert = self_signed(ec_key, "dev-ec"), self_signed(rsa_key, "dev-rsa")
other = ec.generate_private_key(ec.SECP256R1())
jwks = [
    {"name": "ec self-signed", "valid": True, "jwk": jwk(ec_key.public_key(), ec_cert, "ec"), "cert": vector("ec", ec_cert)},
    {"name": "rsa self-signed", "valid": True, "jwk": jwk(rsa_key.public_key(), rsa_cert, "rsa"), "cert": vector("rsa", rsa_cert)},
    {"name": "x5c with another key", "valid": False, "jwk": jwk(other.public_key(), ec_cert, "bad"), "cert": vector("ec", ec_cert)},
]

with open(os.path.join(out, "mtls_vectors.json"), "w") as f:
    json.dump({"ca": base64.b64encode(ca.public_bytes(serialization.Encoding.DER)).decode(),
               "certificates": certs, "jwks": jwks}, f, indent=1, ensure_ascii=False)
    f.write("\n")
