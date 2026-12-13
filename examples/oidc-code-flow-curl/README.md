# The code flow with PKCE, by hand

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Every step of an OpenID Connect sign-in with the authorization code flow and PKCE, as a web app makes it, with `curl` playing both the app and the browser:

1. discovery: the endpoints from `/.well-known/openid-configuration`;
2. a `code_verifier` and its `code_challenge` (S256) made with `openssl`, plus `state` and `nonce`;
3. the authorization request, the sign-in form (with a cookie jar, as a browser keeps cookies), and the code from the `Location` header of the redirect to the app;
4. the token request with the `code_verifier`;
5. the ID token's claims, then `/userinfo` with the access token;
6. a refresh with the refresh token (the request asked for `offline_access`).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
sh flow.sh
```

`flow.sh` prints each step. `sh run.sh` starts IdPify, runs `flow.sh` and stops it.

## What to expect

The redirect goes to `http://localhost:3000/callback?code=...&state=...` with the `state` that was sent. The ID token has `"sub": "alice-1"`, `"aud": "web"` and the `nonce` that was sent, userinfo answers alice's e-mail address, and the refresh gives a new access token. A second use of the code gets `invalid_grant`. The script ends with `oidc-code-flow-curl: ok`.
