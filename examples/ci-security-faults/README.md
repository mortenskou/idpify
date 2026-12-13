# Security testing: does the API refuse broken tokens?

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An API that skips a signature, issuer or audience check still accepts good tokens, so happy-path tests can't tell. Here IdPify has one client per token [fault](../../README.md#security-testing-in-ci), and `check.sh` asks the API under test with a token from each:

| Client | Its access tokens | The API must answer |
|---|---|---|
| `app` | correct | 200 |
| `app-expired` | expired an hour ago | 401 |
| `app-wrong-audience` | `aud` is another API | 401 |
| `app-wrong-issuer` | `iss` with `/wrong-issuer` added | 401 |
| `app-bad-signature` | a tampered signature | 401 |
| `app-unknown-kid` | a `kid` that no published key has | 401 |
| `app-alg-none` | unsigned, `alg` `none` | 401 |
| `app-alg-hs256` | HMAC keyed with IdPify's public key | 401 |
| `app-wrong-alg` | RSA-PSS instead of RS256 | 401 |

The tokens come from `/test/token`, so no browser is needed. `api/` is a stand-in for your API, in Go with the standard library: it reads the keys from `/jwks` and checks the algorithm, signature, `iss`, `aud` and `exp`. With `-naive` it skips the signature check, as a buggy API might, and `check.sh` catches it.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret \
  IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
go run api/main.go -issuer http://localhost:8080 -listen 127.0.0.1:4000 &
API_URL=http://localhost:4000/orders sh check.sh
```

Point `API_URL` at your own API's endpoint. `sh run.sh` runs the check against the stand-in API, then against it with `-naive`.

## What to expect

`check.sh` prints one line per client, such as `app-alg-none: 401 (refused, as it must be)`, and exits with 0. Against the naive API it reports `app-bad-signature: 200 (accepted: the API must refuse it)` and the other signature faults, and exits with 1. The script ends with `ci-security-faults: ok`.
