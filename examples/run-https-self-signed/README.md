# HTTPS with a self-signed certificate

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Some client libraries accept only an https issuer (MSAL, the Okta JWT verifiers, the Auth0 SDKs), and passkeys need a secure context on any host but `localhost`. With `"tls": {"self_signed": true}` IdPify makes a certificate for the issuer's host name and serves https with it:

- the certificate is saved in the data directory as `tls_cert.pem` (with `tls_key.pem`), so it stays the same across restarts and clients can trust it once. It needs a `data_dir`: it does not work with `in_memory`.
- a client trusts it by being given that file. Turning certificate checks off also works, but then the test no longer checks what production does.

How common clients trust it:

| Client | Setting |
|---|---|
| curl | `curl --cacert data/tls_cert.pem https://localhost:8080/healthz` |
| Node.js | `NODE_EXTRA_CA_CERTS=data/tls_cert.pem node app.js` |
| Python (requests, which MSAL and others use) | `REQUESTS_CA_BUNDLE=data/tls_cert.pem python app.py` |
| Go, .NET, curl on Debian or Ubuntu | copy it to `/usr/local/share/ca-certificates/idpify.crt` and run `update-ca-certificates` |

**Passkeys on another host name.** `idp.localtest.me` resolves to `127.0.0.1` without touching `/etc/hosts`. With `"issuer": "https://idp.localtest.me:8080"` the certificate is made for that name, and passkeys are bound to it (`webauthn.rp_id` defaults to the issuer's host). Choose the name before you register passkeys: they don't move to another one. See [HTTPS in CI](../../docs/ci.md#https-in-ci).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
curl --cacert data/tls_cert.pem https://localhost:8080/.well-known/openid-configuration
```

`sh run.sh` does this in a temporary folder, checks that curl refuses the certificate without `--cacert`, gets a token over https, and restarts IdPify to compare the certificate.

## What to expect

The certificate is for `DNS:localhost`. With `--cacert`, discovery names the issuer `https://localhost:8080`; without it, curl refuses the connection. After a restart the certificate's SHA-256 fingerprint is the same. The script ends with `run-https-self-signed: ok`.
