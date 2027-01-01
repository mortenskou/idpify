# Tokens without a browser: the test API

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

API tests need tokens, not sign-in pages. With `test_mode.api_key` set, the [test API](../../docs/test-api.md) gives them:

- `POST /test/reset` between tests: back to the state of a fresh start, with every session and token gone;
- `POST /test/token` for a configured client and user, also with two factors (`"amr": ["pwd", "otp"]` gives `acr` `mfa`);
- `POST /test/saml/response` for SAML service providers: the signed Response IdPify would post to the SP's ACS URL, for a user, without a browser;
- `POST /test/users/{username}/sign-in` for browser tests: a one-time link that signs a browser in, so the app's own flow runs without the sign-in form;
- `GET /test/events` to wait for what IdPify did (here the link's sign-in) instead of sleeping;
- the password grant (`test_mode.password_grant`), which most OAuth libraries support, and which refuses a user who would need a second factor, as Entra ID does.

The test API key comes from a variable. Keep both switches out of any shared environment.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret \
  IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"client_id": "app", "username": "bob", "scope": "openid offline_access", "amr": ["pwd", "otp"]}' \
  http://localhost:8080/test/token
```

`sh run.sh` runs every call with checks.

## What to expect

`/test/reset` answers 204. `/test/token` for bob with two factors gives an ID token with `"acr": "mfa"` and a refresh token. The SAML Response answers `_req1` for alice at the SP's ACS URL. The sign-in link signs a browser in as alice once and is refused the second time. The password grant gives alice tokens, and bob, who has MFA, `invalid_grant`. A wrong API key gets 401. The script ends with `ci-test-api: ok`.
