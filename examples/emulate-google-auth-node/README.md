# Google: google-auth-library for Node

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A Node backend that signs users in with Google and verifies their ID tokens with [`google-auth-library`](https://www.npmjs.com/package/google-auth-library) 11.4.0, tested against IdPify's [Google profile](../../docs/profiles.md#replacing-google-sign-in):

- `new OAuth2Client({clientId, endpoints: {...}})` with every Google URL pointed at IdPify; nothing else changes. `verifyIdToken` fetches the keys from `/oauth2/v1/certs` and checks the issuer `https://accounts.google.com`, `aud` and `exp`;
- the access token is opaque, as Google's; `/tokeninfo` says which client and user it is for;
- faults the library refuses: `expired`, `wrong_audience`, `bad_signature`;
- `google_issuer_without_scheme`: `iss` `accounts.google.com`, the other form Google issues, which the library accepts;
- faults only the app can refuse, because the token is valid: `google_wrong_hd` (another Workspace domain in `hd`) and `google_email_unverified`.

Tokens come from the test API, so no browser is needed. CI only checks that `verify.mjs` parses; it is not run there.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify`) on `http://localhost:8080`, runs `npm ci` in this folder and then `node verify.mjs`.

Tokens that claim Google's issuer are signed with IdPify's key, so only an app told to fetch its keys from IdPify accepts them. Never point a production app's key URLs at a test IdP.

## What to expect

One line per check, such as `ok   web-bad-signature: refused by the library (Invalid token signature)` and `ok   web-wrong-hd: valid for the library, refused by the app (hd wrong-hd.example, email_verified true)`, then `all checks passed` and `emulate-google-auth-node: ok`. Any check that does not hold prints `FAIL` and the script exits with an error.
