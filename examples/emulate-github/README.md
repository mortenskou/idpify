# An app with "Sign in with GitHub", against the GitHub profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify's [GitHub profile](../../docs/profiles.md#replacing-github) serves GitHub's OAuth paths and the REST API's user endpoints as GitHub Enterprise Server has them, so an app's GitHub library needs only its Enterprise base URL set to IdPify. `app.py` does over HTTP, with Python's standard library only, what such a library does, and checks the answers the app reads:

1. the code flow with PKCE (S256) and without `response_type`, and the token answer in GitHub's default form encoding: a `gho_` token, `token_type` `bearer`, scopes separated by commas, an 8-hour expiry;
2. the user from `/api/v3/user` (with the `token` scheme) and `/api/v3/user/emails`, with `X-OAuth-Scopes`;
3. a refresh with a JSON answer: a new pair, and the old access token refused;
4. errors answered with HTTP 200 (`bad_verification_code`, `incorrect_client_credentials`) and `Bad credentials` for an unknown token.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
python3 app.py
```

`sh run.sh` starts IdPify, runs `app.py` and stops it.

## What to expect

Each step prints what it checked, such as `scope: read:user,user:email` and `old access token: 401`. The script ends with `emulate-github: ok`. For Auth.js, OmniAuth, Passport and Go settings, see [Replacing GitHub](../../docs/profiles.md#replacing-github).
