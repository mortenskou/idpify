# An app built for Keycloak, against the Keycloak profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify's [Keycloak profile](../../docs/profiles.md#replacing-keycloak) presents a Keycloak realm, so an app configured for `https://keycloak.example/realms/shop` needs only the host changed. `app.py` does over HTTP, with Python's standard library only, what an app's Keycloak adapter does, and checks the answers the app reads:

1. realm discovery at `/realms/shop/.well-known/openid-configuration`;
2. the code flow with PKCE at the realm's `auth` path, with `session_state` and `iss` in the callback;
3. the tokens: `azp`, `aud` from the client roles, a realm role (`staff`, from alice's group) and a client role (`reader` of `orders`, from `client_roles`), the ID token's `typ`, and the refresh token's `typ` and expiry, which keycloak-js reads;
4. userinfo, introspection with `username`, and userinfo's header-only answer to a bad token;
5. a refresh;
6. the server-side sign-out with the refresh token, after which the refresh token is refused;
7. the SAML descriptor, whose entity ID is the realm URL.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
python3 app.py
```

`sh run.sh` starts IdPify, runs `app.py` and stops it.

## What to expect

Each step prints what it checked, such as `access token aud: ['orders', 'account']` and `client roles of orders: ['reader']`. The refresh token expires in about 1800 seconds (`tokens.refresh_token_ttl` is `30m`, Keycloak's default), and after the sign-out a refresh gets `Invalid refresh token`. The script ends with `emulate-keycloak: ok`. For keycloak-js, Spring Security, Quarkus and Auth.js settings, see [Replacing Keycloak](../../docs/profiles.md#replacing-keycloak).
