# Examples

Small, complete examples of running IdPify by hand and in pipelines. Each folder holds one example: a `README.md` that says what it shows, how to run it and what to expect, and the files you copy.

> [!WARNING]
> IdPify is a test identity provider. Not for production. These examples use test secrets and test-only switches such as the test API.

## Running by hand

| Example | What it shows | Checked in CI |
|---|---|---|
| [`run-binary`](run-binary/) | Download a release, check it against `SHA256SUMS`, start it, check `/healthz` and discovery | run |
| [`run-docker`](run-docker/) | `docker run` with a mounted config, a named volume for state, and `IDPIFY_CONFIG` | run |
| [`run-compose-oauth2-proxy`](run-compose-oauth2-proxy/) | Docker Compose with oauth2-proxy in front of an app; one issuer name for the browser and the proxy | run |
| [`run-https-self-signed`](run-https-self-signed/) | HTTPS with a generated certificate, and how clients trust it | run |
| [`run-sessions-across-restarts`](run-sessions-across-restarts/) | `sessions.persist`: a session and a refresh token survive a restart | run |
| [`export-config`](export-config/) | Export the running server as a `config.json` through the test API, plain and with credentials, and start IdPify again from it | run |
| [`run-admin-ui-tour`](run-admin-ui-tour/) | A walk through the admin UI: users, MFA, clients, faults, sessions, keys | static |

## Pipelines

| Example | What it shows | Checked in CI |
|---|---|---|
| [`ci-shell`](ci-shell/) | A POSIX script for any CI: start, wait, test, always stop, print the log on failure | run |
| [`ci-github-actions`](ci-github-actions/) | GitHub Actions: IdPify as a service container with `IDPIFY_CONFIG`, or the release binary | run (the same steps) |
| [`ci-gitlab`](ci-gitlab/) | GitLab CI: IdPify as a service with `IDPIFY_CONFIG`, or the release binary | static |
| [`ci-azure-pipelines`](ci-azure-pipelines/) | Azure Pipelines with the Entra ID profile: IdPify as a service container, secrets from a variable group | static |
| [`ci-seeding`](ci-seeding/) | The same users, `sub` and signing key on every run | run |
| [`ci-test-api`](ci-test-api/) | `/test/reset`, `/test/token` and the password grant: tokens without a browser | run |
| [`ci-bulk-users`](ci-bulk-users/) | Generate 1000 users and import more from CSV through the test API, on a server with a lowered password hashing cost | run |
| [`ci-snapshots`](ci-snapshots/) | Prepare a state once through the test API, save it as a snapshot, and restore it before each test; download and upload | run |
| [`ci-security-faults`](ci-security-faults/) | One client per token fault, and a script that checks an API refuses each one | run |
| [`ci-playwright`](ci-playwright/) | A browser test: password, TOTP from a fixed seed, and a passkey with a virtual authenticator | syntax |

## Protocols

| Example | What it shows | Checked in CI |
|---|---|---|
| [`oidc-code-flow-curl`](oidc-code-flow-curl/) | The authorization code flow with PKCE, by hand with `curl` | run |
| [`oidc-client-credentials`](oidc-client-credentials/) | Service to service: client credentials for an API's scopes | run |
| [`oidc-spa-cors`](oidc-spa-cors/) | A single-page app's CORS preflight: allowed from its origin, refused from another | run |
| [`oidc-device-flow`](oidc-device-flow/) | The device flow: a code, the user's approval, polling with `authorization_pending` and `slow_down` | run |
| [`oidc-ciba`](oidc-ciba/) | CIBA: a back-channel request, approval through the test API, polling and a ping | run |
| [`oidc-token-exchange`](oidc-token-exchange/) | An API calling another API as the user: RFC 8693 and Entra on-behalf-of | run |
| [`oidc-dpop`](oidc-dpop/) | DPoP-bound tokens with a small Go client; a replayed proof refused | run |
| [`oidc-mtls`](oidc-mtls/) | Mutual TLS with openssl and curl: a client certificate from a test CA, a certificate-bound token, a self-signed client | run |
| [`oidc-fapi2`](oidc-fapi2/) | A FAPI 2.0 Message Signing client in Go: a signed pushed request, a signed response, DPoP-bound tokens, refusals | run |
| [`oidc-backchannel-logout`](oidc-backchannel-logout/) | A receiver for back-channel logout tokens, called at sign-out and admin revocation | run |
| [`oidc-key-rotation`](oidc-key-rotation/) | Rotating and retiring the signing key; what a cached JWKS sees | run |
| [`saml-sp`](saml-sp/) | A SAML service provider: metadata, IdP-initiated SSO, and a signed AuthnRequest | run |
| [`scim-receiver`](scim-receiver/) | SCIM provisioning to a small receiver, and the provisioning log | run |

## Emulation profiles

| Example | What it shows | Checked in CI |
|---|---|---|
| [`emulate-providers`](emulate-providers/) | Every profile's issuer, discovery, key URL and token path, checked with `curl` | run |
| [`emulate-entra-msal-python`](emulate-entra-msal-python/) | MSAL for Python against the Entra ID profile | syntax |
| [`emulate-cognito-aws-jwt-verify`](emulate-cognito-aws-jwt-verify/) | `aws-jwt-verify` (Node) against the Cognito profile | syntax |
| [`emulate-okta-jwt-verifier-python`](emulate-okta-jwt-verifier-python/) | `okta-jwt-verifier` (Python) against the Okta profile | syntax |
| [`emulate-okta-jwt-verifier-node`](emulate-okta-jwt-verifier-node/) | `@okta/jwt-verifier` (Node) against the Okta profile | syntax |
| [`emulate-auth0-python`](emulate-auth0-python/) | `auth0-python` against the Auth0 profile | syntax |
| [`emulate-google-auth-python`](emulate-google-auth-python/) | `google-auth` (Python) against the Google profile | syntax |
| [`emulate-google-auth-node`](emulate-google-auth-node/) | `google-auth-library` (Node) against the Google profile | syntax |
| [`emulate-firebase-admin-python`](emulate-firebase-admin-python/) | The Firebase Admin SDK for Python against the Firebase profile | syntax |
| [`emulate-keycloak`](emulate-keycloak/) | An app built for a Keycloak realm, in Python's standard library: code flow, roles, refresh, server-side sign-out, SAML descriptor | run |
| [`emulate-adfs`](emulate-adfs/) | An app built for AD FS, in Python's standard library: discovery with both issuers, the code flow, `upn` and `unique_name`, userinfo, a multi-resource refresh, MSIS errors, sign-out to a redirect URI | run |
| [`emulate-github`](emulate-github/) | An app with "Sign in with GitHub", in Python's standard library: the code flow with PKCE, GitHub's form, JSON and XML answers, `gho_` tokens, `/api/v3/user` and `/user/emails`, a rotating refresh, errors with status 200 | run |
| [`emulate-apple`](emulate-apple/) | An app with Sign in with Apple, in Python's standard library and `openssl`: a signed client secret, form_post, the `user` field, Hide My Email, refresh, revocation | run |
| [`emulate-b2c`](emulate-b2c/) | An app built for Azure AD B2C, in Python's standard library: policy discovery, code flow, `tfp` and `emails`, API scopes in B2C's form, policy binding, AADB2C errors, sign-out | run |

## What you need

- `curl`, `jq` and a POSIX shell for most examples; `openssl` where an example makes keys or PKCE values.
- The `idpify` binary on your `PATH` (see [Download a release](../README.md#download-a-release)), or set `IDPIFY_BIN` to its path.
- Docker for the examples that use the image or Compose. Set `IDPIFY_IMAGE` to use another image.
- Go for the examples with a small Go program (standard library only).
- Python 3 or Node.js for the library examples, which install their pinned packages in the example's folder (a virtual environment, or `npm ci`).

## Conventions

- **Version.** The examples name IdPify `1.5.0`: the image `ghcr.io/mortenskou/idpify:1.5.0` and the release archives `idpify_1.5.0_<os>_<arch>.tar.gz`. Pin a version in your own setup too, never `latest`.
- **Files.** `config.json` is the IdPify configuration. `example.env` holds test values for the settings the configuration takes from the environment (`${NAME}`). They start with `test-only-`: use your CI system's secret variables instead. `run.sh` runs the example from any folder and exits with an error when the expected result does not occur.
- **Ports.** IdPify listens on `8080`, bound to `127.0.0.1`. Set `IDP_PORT` to use another port; the examples' configurations take it from there.
- **Secrets.** Admin passwords, client secrets, the test API key, provisioning tokens and signing keys come from environment variables. Signing and TLS keys are made when the example runs and never committed. Test users' passwords are test data.
- **Addresses.** `localhost`, Compose service names and `*.localtest.me` (which resolves to `127.0.0.1`), and e-mail addresses at `example.test`.

## How the examples are checked

`go test ./...` checks every example without running it: its README, that its configurations load, that its scripts parse, that its pipeline files follow this repository's workflow rules, that it names one IdPify version, that it holds no secrets, and that its Python and Node dependencies are pinned. The repository's `examples` CI job runs every example marked "run" against IdPify built from the same commit, and parses the programs of every example marked "syntax" without installing anything. The library examples are not run in CI; each says which version of its library it was written against. "static" examples have nothing to run.

```sh
sh tools/examples.sh                    # all examples; skips those whose tools are missing
sh tools/examples.sh examples/ci-shell  # one example
EXAMPLES_STRICT=1 sh tools/examples.sh  # as in CI: a skipped example is a failure
```
