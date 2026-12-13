# Signing key rotation

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Real identity providers rotate their signing keys, and apps that cache the JWKS often break when they do. A test can rotate IdPify's key whenever it likes, through the test API (or the "Signing keys" card on the admin overview):

1. **Rotate** (`POST /test/keys/rotate`): a new key signs every token from now on. `/jwks` lists both keys, the new one first, so tokens signed just before still verify. An app must look keys up by `kid`, and fetch the JWKS again when it sees a `kid` it does not know.
2. **Retire** (`POST /test/keys/retire`): only the new key is published. Tokens signed with the old key are refused: IdPify's userinfo answers 401 and introspection `active: false`. An app must stop trusting the old key too.

`/jwks` may be cached for 5 minutes (`Cache-Control: max-age=300`); what your app does with that cache is part of the test. In memory, a rotation lasts until the next start; with a `data_dir`, it is saved. See [Rotating the signing key](../../docs/signing-keys.md#rotating-the-signing-key).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret \
  IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
curl -s http://localhost:8080/jwks | jq '[.keys[].kid]'
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/keys/rotate
curl -s http://localhost:8080/jwks | jq '[.keys[].kid]'
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/keys/retire
```

`sh run.sh` does this with a token from before the rotation, and checks it at each step.

## What to expect

Before: one key. After the rotation: `{"current": "<new kid>", "previous": "<old kid>", ...}`, and the JWKS lists the new kid, then the old one; new tokens carry the new kid, and the old token still gets 200 at userinfo. After retiring: one key again, the new one, and the old token gets 401. The script ends with `oidc-key-rotation: ok`.
