# Okta: @okta/jwt-verifier for Node

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An API or web app that verifies Okta tokens with [`@okta/jwt-verifier`](https://www.npmjs.com/package/@okta/jwt-verifier) 4.0.2, tested against IdPify's [Okta profile](../../docs/profiles.md#replacing-okta) with only the issuer changed:

- the issuer is `https://localhost:8080/oauth2/default`, the `default` authorization server. The verifier refuses an http issuer, so IdPify runs on https with `tls.self_signed`, and Node trusts its certificate through `NODE_EXTRA_CA_CERTS`;
- `verifyAccessToken(token, "api://default")` and `verifyIdToken(token, "web", nonce)` accept good tokens: the access token has `cid`, `uid` (the Okta user ID `00u…`), `sub` (the username) and `scp` as an array;
- one client per fault: `expired`, `wrong_audience` and `bad_signature` tokens are refused;
- `okta_scp_string` writes `scp` as one string. The verifier still accepts the token, and its `assertClaims` `scp.includes` would match a substring, so the API has to check that `scp` is an array.

Tokens come from the test API, so no browser is needed. CI only checks that `verify.mjs` parses; it is not run there.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify`) on `https://localhost:8080`, runs `npm ci` in this folder, then `node verify.mjs` with `NODE_EXTRA_CA_CERTS` pointing at IdPify's `tls_cert.pem`. In your own setup, point the verifier's `issuer` at IdPify the same way.

## What to expect

One line per check, such as `ok   web-bad-signature access token: refused (Signature verification failed)`, then `all checks passed` and `emulate-okta-jwt-verifier-node: ok`. Any check that does not hold prints `FAIL` and the script exits with an error.
