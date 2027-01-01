# Back-channel logout

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An app that keeps its own session must hear when the user's session at the IdP ends. With a `backchannel_logout_uri`, IdPify POSTs a signed [logout token](../../docs/oidc.md#back-channel-logout) to the app, before it answers the request that ended the session.

`receiver/main.go` is that endpoint, in Go with the standard library. It checks the token as the specification asks: an RS256 signature by a key from `/jwks`, `iss`, `aud` (its client ID), `iat` and `exp`, `typ` `logout+jwt`, the back-channel logout event, a `sid`, and no `nonce`. It answers 200 for a good token and 400 otherwise, and lists the logouts it accepted at `GET /logouts`.

`run.sh` signs alice in to the app with `curl` and ends her session in two ways:

1. the app signs alice out at `/logout`, with her ID token as `id_token_hint`;
2. an administrator revokes her session on the admin sessions page (the form with its CSRF token, as a browser posts it).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
go run receiver/main.go -issuer http://localhost:8080 -client app -listen 127.0.0.1:3000 &
```

Then sign in at <http://localhost:8080/authorize?response_type=code&client_id=app&redirect_uri=http://localhost:3000/callback&scope=openid> as `alice` / `alice-pass`, and sign out at <http://localhost:8080/logout> (IdPify asks first, as the request carries no ID token). The receiver logs `logout: sid=... sub=alice-1`.

`sh run.sh` does both cases and checks them. `APP_PORT` changes the receiver's port (default 3000).

## What to expect

Each time, the receiver has accepted one more logout token, and its `sid` is the one in the ID token of that sign-in. The "Signed out" page names the app. After the revocation, alice's browser is signed out. The script ends with `oidc-backchannel-logout: ok`.

Expired sessions, a new sign-in that replaces a session, and `/test/reset` send no logout token.
