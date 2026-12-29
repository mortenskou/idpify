# Mutual TLS client authentication

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

[Mutual TLS](../../docs/oidc.md#mutual-tls) (RFC 8705): a client authenticates with the TLS client certificate it presents, and its access tokens are bound to that certificate.

- `tls.client_certificates` makes IdPify ask every connection for a certificate, on the same port; clients without one work as before. `tls.client_ca` names the CA that issues `tls_client_auth` clients' certificates.
- The client `svc` is `tls_client_auth`: its certificate must come from that CA and have the subject `CN=svc,O=Example`. It has no secret.
- `tls_client_certificate_bound_access_tokens` binds its tokens: they carry `cnf.x5t#S256`, the SHA-256 of the certificate, and userinfo takes them only over a connection with the same certificate. Your API does the same check.
- A `self_signed_tls_client_auth` client registers its certificate in the `x5c` of a key in its `jwks`; no CA is involved. The script registers one through [dynamic registration](../../docs/oidc.md#dynamic-client-registration).

## Run it

Make a test CA and a client certificate in the folder you start IdPify from (the configuration reads `./client-ca.pem`):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout ca.key -out client-ca.pem -subj "/CN=Example test CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout svc.key -out svc.csr -subj "/O=Example/CN=svc"
printf 'extendedKeyUsage=clientAuth\n' >svc.ext
openssl x509 -req -in svc.csr -CA client-ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile svc.ext -out svc.pem

export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_REGISTRATION_TOKEN=test-only-registration-token
idpify -config config.json &
curl --cacert data/tls_cert.pem --cert svc.pem --key svc.key https://localhost:8080/token \
  -d grant_type=password -d client_id=svc -d username=alice -d password=alice-pass -d scope=openid
```

`sh run.sh` does all of this in a temporary folder, then checks the token's binding, userinfo with and without the certificate, the refusals, and a self-signed client.

## What to expect

Discovery lists `tls_client_auth` and `self_signed_tls_client_auth`, and `tls_client_certificate_bound_access_tokens: true`. The access token's `cnf.x5t#S256` equals the certificate's SHA-256 (`openssl x509 -in svc.pem -outform DER | openssl dgst -sha256 -binary`, base64url). Userinfo answers 200 with the certificate and 401 without it. `svc` without a certificate, or with one its CA did not issue, gets 401 `invalid_client`, and so does the self-signed client with another certificate. The script ends with `oidc-mtls: ok`.
