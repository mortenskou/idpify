# Auth0 with auth0-python

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A Python backend on [auth0-python](https://pypi.org/project/auth0-python/) 6.12.0, tested against IdPify's [Auth0 profile](../../docs/profiles.md#replacing-auth0) with IdPify's host and port as the tenant domain (`localhost:8080`):

- `GetToken(domain, client_id, client_secret=...)` for the password grant with an `audience`, client credentials for an API, and a refresh; `Users(domain).userinfo(...)`; `RevokeToken(...).revoke_refresh_token(...)`;
- `TokenVerifier(signature_verifier=AsymmetricSignatureVerifier("https://{domain}/.well-known/jwks.json"), issuer="https://{domain}/", audience=client_id)`: Auth0's issuer has a trailing slash, and `sub` is `auth0|<user id>`;
- an Auth0 API is an IdPify client with `api_scopes`, whose client ID is the API identifier (`https://api.example.com/`);
- the SDK builds `https://` URLs from the domain, so IdPify runs with `tls.self_signed` and Python trusts its `tls_cert.pem` through `REQUESTS_CA_BUNDLE` ([HTTPS in CI](../../docs/ci.md#https-in-ci));
- ID tokens from the fault clients `bad_signature`, `expired`, `wrong_audience` and `wrong_issuer` are refused by `TokenVerifier`.

The password grant is IdPify's test-mode grant (`test_mode.password_grant`, `grant_type=password`); Auth0's `password-realm` grant is not emulated.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify` on the `PATH`) in a temporary folder, installs the pinned packages from `requirements.txt` with `pip install --require-hashes` in a temporary virtual environment, and runs `app.py`. To run `app.py` against an IdPify you started yourself, set `IDP_DOMAIN`, `IDP_CLIENT_SECRET` and `REQUESTS_CA_BUNDLE`.

This repository's CI only parses `app.py`; it does not install the packages or run it.

## What to expect

```
ID token (web)                 accepted, sub auth0|alice-1
userinfo                       email alice@example.test
ID token (web-bad-signature)   refused: Invalid token signature.
ID token (web-expired)         refused: Expiration Time (exp) claim error in the ID token; ...
ID token (web-wrong-audience)  refused: Audience (aud) claim mismatch in the ID token; ...
ID token (web-wrong-issuer)    refused: Issuer (iss) claim mismatch in the ID token; ...
client credentials             token_type Bearer, expires_in 3599
revoked refresh token          refused: 400: refresh token is invalid or expired
```

`app.py` exits with 1 when a result is not the expected one. The script ends with `emulate-auth0-python: ok`.
