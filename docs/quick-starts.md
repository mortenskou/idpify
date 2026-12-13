# Quick starts by use case

Short recipes for the common ways to use IdPify, each with its configuration and an example.

- [Test an OIDC web app in CI](#test-an-oidc-web-app-in-ci)
- [Test a single-page app](#test-a-single-page-app)
- [Test a SAML service provider](#test-a-saml-service-provider)
- [Replace a hosted identity provider](#replace-a-hosted-identity-provider)
- [Provision users with SCIM](#provision-users-with-scim)
- [Test the device flow and CIBA](#test-the-device-flow-and-ciba)

Each recipe is the shortest path. The linked sections have the details.

## Test an OIDC web app in CI

1. Seed the app's client and the test users in a config file, with fixed user IDs, and run IdPify with `"in_memory": true`. [Running in CI](ci.md) has a complete file.
2. Point the app at the issuer: discovery at `<issuer>/.well-known/openid-configuration`, plus the client ID, secret and redirect URI from the file.
3. Drive the sign-in with a browser test (Playwright, Selenium, Cypress) and the users' passwords. For a second factor, give the user a fixed `totp_secret` and compute the code, or set `test_mode.magic_otp`.
4. Reset between tests with `POST /test/reset`, and get tokens without a browser with `POST /test/token` ([Test API](test-api.md)).

Examples: [`examples/ci-playwright`](../examples/ci-playwright/), [`examples/ci-test-api`](../examples/ci-test-api/), [`examples/oidc-code-flow-curl`](../examples/oidc-code-flow-curl/).

```json
{
  "issuer": "http://localhost:8080",
  "in_memory": true,
  "admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
  "test_mode": {"api_key": "${IDP_TEST_API_KEY}"},
  "users": [{"id": "alice-1", "username": "alice", "password": "alice-pass", "email": "alice@example.test"}],
  "clients": [{"client_id": "app", "client_secret": "app-secret", "redirect_uris": ["http://localhost:3000/callback"]}]
}
```

## Test a single-page app

Register the app as a public client: no secret, PKCE required. IdPify answers CORS requests from the origins of the client's redirect URIs, so there is nothing else to turn on.

```json
{"client_id": "spa", "public": true, "redirect_uris": ["http://localhost:5173/callback"],
 "post_logout_redirect_uris": ["http://localhost:5173/"]}
```

- Use the code flow with PKCE (`S256`), as oidc-client-ts, MSAL.js, auth0-spa-js and Okta Auth JS do.
- Ask for `offline_access` if the app refreshes tokens ([Refresh tokens](oidc.md#refresh-tokens)). Silent sign-in in a hidden iframe is not supported.
- Origins other than the redirect URIs' (another dev server port, a preview URL) go in `allowed_origins`. `allow_any_origin` is for quick local tests. See [Browser apps (CORS)](oidc.md#browser-apps-cors).
- The example config's `demo-spa` client is set up this way, with MFA required.

Example: [`examples/oidc-spa-cors`](../examples/oidc-spa-cors/).

## Test a SAML service provider

1. Give the SP the IdP metadata URL, `<issuer>/saml/metadata`. It holds the entity ID, the SSO and Single Logout URLs and the signing certificate.
2. Register the SP: paste its metadata XML in the admin UI, or add it to `service_providers`:

   ```json
   {"entity_id": "http://localhost:4000/saml/metadata", "acs_urls": ["http://localhost:4000/saml/acs"],
    "nameid_format": "persistent", "slo_url": "http://localhost:4000/saml/slo", "slo_binding": "redirect"}
   ```

3. Sign in from the SP (SP-initiated), or start at `/saml/idp-init?sp=<entity ID>` (IdP-initiated, URL-encode the entity ID; `RelayState` is passed on).
4. With a fixed user `id` and the `persistent` NameID format, the NameID is the same on every run. If the SP pins the IdP certificate, keep the data directory or set `signing.key` and `signing.certificate` ([Decide what should persist](../README.md#4-decide-what-should-persist)).

See [SAML 2.0](saml.md) for encryption and SOAP logout, and [Security testing in CI](../README.md#security-testing-in-ci) for the SAML faults.

Example: [`examples/saml-sp`](../examples/saml-sp/).

## Replace a hosted identity provider

Choose an emulation profile, keep your app's settings, and change only the host:

```json
"emulate": {"profile": "entra", "entra": {"tenant_id": "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"}}
```

| Provider | `emulate.profile` | Required setting | Details |
|---|---|---|---|
| Microsoft Entra ID | `entra` | `emulate.entra.tenant_id` | [Replacing Entra ID](profiles.md#replacing-entra-id) |
| Amazon Cognito | `cognito` | `emulate.cognito.user_pool_id` | [Replacing Amazon Cognito](profiles.md#replacing-amazon-cognito) |
| Okta | `okta` | none | [Replacing Okta](profiles.md#replacing-okta) |
| Auth0 | `auth0` | none | [Replacing Auth0](profiles.md#replacing-auth0) |
| Google Sign-In | `google` | none | [Replacing Google Sign-In](profiles.md#replacing-google-sign-in) |
| Firebase Authentication | `firebase` | `emulate.firebase.project_id` | [Replacing Firebase Authentication](profiles.md#replacing-firebase-authentication) |

Many provider SDKs insist on https: see [HTTPS in CI](ci.md#https-in-ci). A server has one profile; for an app that uses two providers, run two instances ([Emulation profiles](profiles.md)). Each profile is compatibility with that provider's protocols for testing; IdPify is not affiliated with any of them.

Example: [`examples/emulate-providers`](../examples/emulate-providers/), and one example per provider library under [Emulation profiles](../examples/README.md#emulation-profiles).

## Provision users with SCIM

Point a provisioning target at your app's SCIM 2.0 endpoint, then create, change and delete users in the admin UI or through the test API. Each change reaches your app before the call returns, so a test can check the app straight away.

```json
"provisioning": [{"id": "app", "base_url": "http://localhost:3000/scim/v2", "token": "${SCIM_TOKEN}"}]
```

```sh
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"username": "dave", "password": "dave-pass", "email": "dave@example.test"}' http://localhost:8080/test/users
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/provisioning/app/log
```

`"patch_style": "entra"` reproduces Entra ID's PATCH quirks, and the `wrong_token` and `no_token` faults check that your SCIM server refuses unauthenticated requests. See [Provisioning (SCIM)](provisioning.md).

Example: [`examples/scim-receiver`](../examples/scim-receiver/).

## Test the device flow and CIBA

- **Device flow** (command-line tools, TVs): set `"device_flow": {"enabled": true}`. The device calls `/device_authorization`, the user enters the code at `<issuer>/device`, and the device polls `/token`. Shorten `interval` and `code_lifetime` to reach `slow_down` and `expired_token` quickly. See [Device flow](oidc.md#device-flow).
- **CIBA** (call centres, point of sale): set `"ciba": {"enabled": true}`. A confidential client calls `/bc-authorize` with a `login_hint`, the user approves under **Sign-in requests** on their account page, and the client polls `/token` or is pinged. In CI, answer with `/test/ciba/approve` or `/test/ciba/deny`. See [CIBA](oidc.md#ciba).

Examples: [`examples/oidc-device-flow`](../examples/oidc-device-flow/), [`examples/oidc-ciba`](../examples/oidc-ciba/).
