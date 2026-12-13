# Google Sign-In with google-auth (Python)

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A Python backend that verifies Google ID tokens with [google-auth](https://pypi.org/project/google-auth/) 2.63.5, tested against IdPify's [Google profile](../../docs/profiles.md#replacing-google-sign-in) without changing its checks:

- tokens carry Google's issuer `https://accounts.google.com`, and a user ID of 21 digits keeps it as `sub`;
- `verify_oauth2_token` reads Google's PEM certificates from a module constant, which the test points at IdPify's `/oauth2/v1/certs`; `verify_token` takes IdPify's JWKS, `/oauth2/v3/certs`, as `certs_url`;
- the app's own checks after the library's: `email_verified`, and `hd` for a Workspace domain (`emulate.google.hosted_domains`);
- one client per fault. google-auth accepts `accounts.google.com` without the scheme (`google_issuer_without_scheme`), as it must, and refuses `bad_signature`, `expired` and `wrong_audience`; the app's `hd` check refuses `google_wrong_hd`.

The tokens come from the [test API](../../docs/test-api.md), so no browser is needed. Never point a production app's key URL at a test IdP.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify` on the `PATH`), installs the pinned packages from `requirements.txt` with `pip install --require-hashes` in a temporary virtual environment, and runs `app.py`. To run `app.py` against an IdPify you started yourself, set `IDP_URL` and `IDP_TEST_API_KEY`.

This repository's CI only parses `app.py`; it does not install the packages or run it.

## What to expect

```
web                        accepted (sub 109876543210987654321, iss https://accounts.google.com)
web-issuer-without-scheme  accepted (sub 109876543210987654321, iss accounts.google.com)
web-bad-signature          refused: Could not verify token signature.
web-expired                refused: Token expired, ...
web-wrong-audience         refused: Token has wrong audience urn:idpify:wrong-audience, ...
web-wrong-hd               refused: hd is 'wrong-hd.example', not example.test
verify_token with the JWKS: sub 109876543210987654321
```

`app.py` exits with 1 when a token is accepted or refused against expectation. The script ends with `emulate-google-auth-python: ok`.
