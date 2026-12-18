# Entra ID with MSAL for Python

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An app and two APIs on [MSAL for Python](https://pypi.org/project/msal/) 1.40.0, tested against IdPify's [Entra ID profile](../../docs/profiles.md#replacing-entra-id) with the tenant authority `https://idp/6f1c2e4a-0b9d-4c3e-8a7f-123456789abc` and `validate_authority=False`:

1. **Client credentials:** a daemon gets an app-only token for the stock API (`api://api-b/.default`), with `idtyp` `app`.
2. **The password flow:** `acquire_token_by_username_password` for alice, with a token for the orders API (`api://api-a/access_as_user`). MSAL first asks `/common/userrealm/alice` at the authority's host *without the port*, so IdPify must listen on 443.
3. **On-behalf-of:** the orders API calls the stock API as alice (`acquire_token_on_behalf_of`); the token has `aud` `api-b`, `azp` `api-a` and alice's `oid`.
4. **Refresh:** MSAL asks for `offline_access`, so the on-behalf-of answer has a refresh token, which `acquire_token_by_refresh_token` redeems.

MSAL requires https. `run.sh` makes a certificate for the host name `idp` before IdPify starts, IdPify serves it (`tls.cert`, `tls.key`), and the app container trusts it through `REQUESTS_CA_BUNDLE`. See [HTTPS in CI](../../docs/ci.md#https-in-ci). Docker Compose gives both containers the name `idp` and lets IdPify listen on 443 inside its container; on the host it is published on `127.0.0.1:8443`.

## Run it

```sh
sh run.sh
```

It makes the certificate, starts IdPify (`IDPIFY_IMAGE`, default `ghcr.io/mortenskou/idpify:1.3.0`), and runs `app.py` in a Python container, which installs the pinned packages from `requirements.txt` with `pip install --require-hashes`.

To run `app.py` on your machine instead, run IdPify on https with this `config.json` (set `IDP_HOST`, `IDP_LISTEN`, `IDP_TLS_CERT` and `IDP_TLS_KEY`), and set `IDP_URL`, `REQUESTS_CA_BUNDLE` and the secrets from `example.env`. On a port other than 443, `app.py` skips the password flow and gets alice's token from the [test API](../../docs/test-api.md) instead (`IDP_TEST_API_KEY`).

This repository's CI only parses `app.py`; it does not install the packages or run it.

## What to expect

```
client credentials         aud api-b, idtyp app
password flow              oid 3f1d7c2a-6b8e-4c5d-9a0f-1e2d3c4b5a69, tid 6f1c2e4a-0b9d-4c3e-8a7f-123456789abc
alice's token for API A    aud api-a, scp access_as_user
on-behalf-of               aud api-b, azp api-a, scp read write
refresh of on-behalf-of    aud api-b, azp api-a
```

`app.py` exits with 1 when a result is not the expected one. The script ends with `emulate-entra-msal-python: ok`.
