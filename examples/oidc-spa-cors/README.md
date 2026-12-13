# A single-page app's CORS requests

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A single-page app (MSAL.js, oidc-client-ts, auth0-spa-js, Okta Auth JS) calls the token endpoint and userinfo with `fetch()` from its own origin, so the browser asks IdPify first with a CORS preflight. The app is a public client: no secret, PKCE.

- The origins of the client's redirect URIs are allowed with nothing to turn on: here `http://localhost:5173`.
- Other origins of the same app, such as a preview server on another port, go in `allowed_origins`: here `http://localhost:4173`.
- Any other origin gets 403 for the preflight. Its token request gets 400 `invalid_request`, which names the origin and how to allow it, before a code is used up.
- Discovery and `/jwks` answer `Access-Control-Allow-Origin: *`.

`run.sh` sends the requests a browser would send, with `curl` and an `Origin` header. See [Browser apps (CORS)](../../docs/oidc.md#browser-apps-cors).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
curl -si -X OPTIONS -H "Origin: http://localhost:5173" -H "Access-Control-Request-Method: POST" \
  http://localhost:8080/token
```

`sh run.sh` sends every request and checks the answers.

## What to expect

The preflights from `http://localhost:5173` and `http://localhost:4173` get 204 with `Access-Control-Allow-Origin` set to that origin; the one from `http://localhost:8000` gets 403 without it. A token request from `http://localhost:8000` gets `origin http://localhost:8000 is not allowed for client spa: ...`. Userinfo answers the app's origin, and `/jwks` answers `*`. The script ends with `oidc-spa-cors: ok`.
