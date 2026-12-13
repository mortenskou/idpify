# Okta with okta-jwt-verifier (Python)

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An API and a web app protected by Okta, verifying tokens with [okta-jwt-verifier](https://pypi.org/project/okta-jwt-verifier/) 0.5.0, tested against IdPify's [Okta profile](../../docs/profiles.md#replacing-okta):

- the issuer is `https://localhost:8080/oauth2/default`, the `default` authorization server, and access tokens are for `api://default`;
- `AccessTokenVerifier(issuer=..., audience="api://default")` and `IDTokenVerifier(issuer=..., client_id=..., audience=...)` read the keys from `{issuer}/v1/keys`;
- the library requires https, so IdPify runs with `tls.self_signed`: it makes a certificate for `localhost` and keeps it in its data directory as `tls_cert.pem`. Python trusts it through `REQUESTS_CA_BUNDLE` (requests) and `SSL_CERT_FILE` (aiohttp, which fetches the keys). See [HTTPS in CI](../../docs/ci.md#https-in-ci);
- one client per fault: `wrong_audience`, `wrong_issuer`, `bad_signature`, `expired` and `alg_none`, each refused for both tokens.

The tokens come from the [test API](../../docs/test-api.md), so no browser is needed.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify` on the `PATH`) in a temporary folder, installs the pinned packages from `requirements.txt` with `pip install --require-hashes` in a temporary virtual environment, and runs `app.py`. To run `app.py` against an IdPify you started yourself, set `IDP_URL`, `IDP_TEST_API_KEY`, `REQUESTS_CA_BUNDLE` and `SSL_CERT_FILE`.

This repository's CI only parses `app.py`; it does not install the packages or run it.

## What to expect

```
web                  access token  accepted
web                  ID token      accepted
web-wrong-audience   access token  refused: Audience doesn't match
web-wrong-audience   ID token      refused: Claim "aud" does not match Client ID.
web-wrong-issuer     access token  refused: Invalid issuer
...
web-alg-none         ID token      refused: Header claim "alg" is invalid.
```

`app.py` exits with 1 when a token is accepted or refused against expectation. The script ends with `emulate-okta-jwt-verifier-python: ok`.
