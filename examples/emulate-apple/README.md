# An app with Sign in with Apple, against the Apple profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify's [Apple profile](../../docs/profiles.md#replacing-sign-in-with-apple) presents Sign in with Apple's web flow, so an app's Apple sign-in can be tested without Apple's servers. `app.py` does over HTTP, with Python's standard library and `openssl`, what an app's Sign in with Apple code does, and checks the answers the app reads:

1. discovery, with Apple's issuer and paths;
2. the first sign-in with `response_mode=form_post` and the `name email` scopes: the email choice (Hide My Email), and the `user` form field with the name and the relay address;
3. the code exchanged at `/auth/token` with a client secret the app signs: an ES256 JWT, signed by `openssl` with a key `run.sh` makes, as Apple's developer account hands one out; the ID token's `iss`, `aud`, `nonce`, `sub` in Apple's form, `email`, `is_private_email` and `real_user_status`;
4. a second sign-in, without the `user` field and with the same `sub`;
5. a refresh, which returns a new ID token and keeps the refresh token;
6. Apple's bare error answer to a client secret with the wrong `aud`;
7. revocation, after which the refresh token is refused.

## Run it

```sh
sh run.sh
```

`run.sh` makes the client key with `openssl`, gives IdPify its public half through `APPLE_KEY_X` and `APPLE_KEY_Y`, starts IdPify, runs `app.py` and stops it.

## What to expect

Each step prints what it checked, such as `is_private_email: True` and `wrong aud in the client secret: (400, {'error': 'invalid_client'})`. The relay address and `sub` are the same on every run for alice and the team ID `EXAMPLE123`. The script ends with `emulate-apple: ok`.
