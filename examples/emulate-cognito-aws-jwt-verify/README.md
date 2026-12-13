# Cognito: aws-jwt-verify for Node

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An API behind an Amazon Cognito user pool that checks tokens with [`aws-jwt-verify`](https://www.npmjs.com/package/aws-jwt-verify) 5.2.1, tested against IdPify's [Cognito profile](../../docs/profiles.md#replacing-amazon-cognito) without changing the verifier:

- `CognitoJwtVerifier.create({userPoolId, tokenUse, clientId})` builds the issuer `https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example1` and the key URL itself, and cannot be pointed elsewhere. So IdPify's `issuer` is `https://cognito-idp.us-east-1.amazonaws.com`, and in `compose.yaml` that host name is a network alias of the IdPify container, listening on 443;
- the certificate is made by `run.sh` for that name and trusted by Node through `NODE_EXTRA_CA_CERTS`;
- good ID and access tokens are accepted (`token_use`, `cognito:username`, `client_id`);
- `cognito_wrong_token_use` swaps `token_use` in validly signed tokens: the ID token verifier refuses the ID token, the access token verifier the access token. `expired`, `bad_signature` and `wrong_audience` are refused too.

Without the alias (IdPify on `localhost`), `verify.mjs` fetches the keys from `IDP_URL` and hands them to the verifier with `cacheJwks`, the other way the [profile's section](../../docs/profiles.md#replacing-amazon-cognito) describes.

Tokens come from the test API, so no browser is needed. CI only checks that `verify.mjs` parses; it is not run there.

## Run it

```sh
sh run.sh
```

It needs Docker with Compose and `openssl`. It makes the certificate in a temporary folder, starts IdPify (`IDPIFY_IMAGE`, default `ghcr.io/mortenskou/idpify:1.1.0`), waits for `/healthz`, runs `npm ci` and `node verify.mjs` in the `verify` container, and stops everything.

## What to expect

One line per check, such as `ok   web-wrong-token-use ID token: refused (Token use not allowed: access. Expected: id)`, then `all checks passed` and `emulate-cognito-aws-jwt-verify: ok`. Any check that does not hold prints `FAIL` and the script exits with an error.
