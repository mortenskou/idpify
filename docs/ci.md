# Running in CI

Running IdPify in a pipeline: a reproducible setup, service containers, HTTPS and testing tips.

- [Reproducible setup](#reproducible-setup)
- [Service containers](#service-containers)
- [HTTPS in CI](#https-in-ci)
- [Testing tips](#testing-tips)

## Reproducible setup

A pipeline can set everything up from the configuration file and never needs the admin UI. The settings that matter:

- `in_memory: true`: every run starts from the file alone.
- `id` on each user: the same `sub` and SAML NameID on every run, so tests can assert on them and the app under test can have matching accounts.
- `signing.key` and `signing.certificate`: the same signing key and certificate on every run, so the app can pin the IdP certificate or use a saved copy of the metadata.
- `totp_secret` on users that need a second factor, so tests compute codes themselves (or `test_mode.magic_otp`).
- `disabled: true` for a user that tests a refused sign-in, and `fault` on a client or SP to test that the app rejects bad responses ([Security testing in CI](../README.md#security-testing-in-ci)).
- Secrets from the environment with `${NAME}`.
- With a persistent `data_dir` instead of `in_memory`, `seed_mode: "overwrite"` makes each start apply the file again.

Make a signing key and certificate once and store them with the pipeline's secrets (not in the repository):

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=idpify" \
  -keyout signing.key -out signing.crt
```

A complete example (`IDP_ADMIN_PASSWORD`, `IDP_CLIENT_SECRET`, `IDP_TEST_API_KEY` and `APP_URL` come from the pipeline):

<!-- ci-example: loaded by a test in internal/config -->
```json
{
  "issuer": "http://localhost:8080",
  "in_memory": true,
  "test_mode": {"api_key": "${IDP_TEST_API_KEY}", "password_grant": true},
  "signing": {"key": "${IDP_SIGNING_KEY:-./ci/signing.key}", "certificate": "${IDP_SIGNING_CERT:-./ci/signing.crt}"},
  "admin": {"id": "admin", "username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
  "users": [
    {"id": "alice-1", "username": "alice", "password": "alice-pass", "email": "alice@example.test", "groups": ["staff"]},
    {"id": "bob-1", "username": "bob", "password": "bob-pass", "email": "bob@example.test", "mfa": "required", "totp_secret": "JBSWY3DPEHPK3PXP"},
    {"id": "carol-1", "username": "carol", "password": "carol-pass", "email": "carol@example.test", "disabled": true}
  ],
  "clients": [
    {"client_id": "app", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["${APP_URL}/callback"],
     "post_logout_redirect_uris": ["${APP_URL}/"]},
    {"client_id": "app-expired", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["${APP_URL}/callback"], "fault": "expired"}
  ],
  "service_providers": [
    {"entity_id": "${APP_URL}/saml/metadata", "acs_urls": ["${APP_URL}/saml/acs"], "nameid_format": "persistent"}
  ]
}
```

Then start it with `idpify -config ci.json` and wait until `/healthz` answers. Alice's ID token then always has `"sub": "alice-1"`, and a SAML assertion for her always has the NameID `alice-1`. Call `POST /test/reset` between test cases (see [Test API](test-api.md)). Instead of a second client per fault (`app-expired`), a test can also switch the one client with `PATCH /test/clients/app` (`{"fault": "expired"}`), and lock an account or change the lockout settings through the same API; the reset restores the file's settings.

Examples: [`examples/ci-seeding`](../examples/ci-seeding/) checks that two runs give the same `sub`, key ID and certificate; [`examples/ci-shell`](../examples/ci-shell/) is a start, wait, test and stop script for any CI.

## Service containers

A GitHub Actions or GitLab CI service container starts before the job checks out the repository, so it cannot mount a `config.json` from it. Give it the configuration in [`IDPIFY_CONFIG`](configuration.md#configuration-in-an-environment-variable) instead, with the secrets in their own variables:

```yaml
jobs:
  e2e:
    runs-on: ubuntu-latest
    services:
      idp:
        image: ghcr.io/mortenskou/idpify:1.2.3
        ports: ["8080:8080"]
        env:
          IDP_ADMIN_PASSWORD: ${{ secrets.IDP_ADMIN_PASSWORD }}
          IDP_CLIENT_SECRET: ${{ secrets.IDP_CLIENT_SECRET }}
          IDPIFY_CONFIG: |
            {
              "issuer": "http://localhost:8080",
              "in_memory": true,
              "admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
              "users": [{"id": "alice-1", "username": "alice", "password": "alice-pass"}],
              "clients": [{"client_id": "app", "client_secret": "${IDP_CLIENT_SECRET}",
                           "redirect_uris": ["http://localhost:3000/callback"]}]
            }
    steps:
      - name: Wait for the identity provider
        run: |
          for i in $(seq 1 30); do
            curl -sf http://localhost:8080/healthz && exit 0
            sleep 1
          done
          exit 1
```

Examples: [`examples/ci-github-actions`](../examples/ci-github-actions/), [`examples/ci-gitlab`](../examples/ci-gitlab/), [`examples/ci-azure-pipelines`](../examples/ci-azure-pipelines/).

The block scalar (`|`) needs no escaping. `${IDP_ADMIN_PASSWORD}` is substituted by IdPify, after the JSON is parsed, from the container's own environment; `${{ ... }}` is GitHub's syntax and is resolved before the container starts. Signing keys and TLS certificates are file paths, so with a service container use `in_memory` (a key is generated) or mount the files in a later step's `docker run`.

## HTTPS in CI

IdPify works over plain http, and so do most OIDC and SAML libraries in test settings. Some refuse anything but https: MSAL, the Okta JWT verifiers, the Auth0 SDKs, and `aws-jwt-verify` with Cognito's issuer. With those, run IdPify on https:

1. **Pick the host name the app uses to reach IdPify**: `localhost` when both run on the runner, or the service name (`idp`) in Docker Compose or a GitHub Actions service container. No real domain is needed. Set `issuer` to it, e.g. `"issuer": "https://idp"`.
2. **Get a certificate for that name.** Either set `"tls": {"self_signed": true}`, which creates one for the issuer's host and saves it as `data_dir/tls_cert.pem` (not with `in_memory`), or create it in the pipeline first, so the app's trust setup does not wait for IdPify:

   ```sh
   openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=idp" \
     -addext "subjectAltName=DNS:idp" -keyout ci/tls.key -out ci/tls.crt
   ```

   and set `"tls": {"cert": "./ci/tls.crt", "key": "./ci/tls.key"}`.
3. **Make the app trust it**: `REQUESTS_CA_BUNDLE=ci/tls.crt` (Python with requests, which MSAL uses), `NODE_EXTRA_CA_CERTS=ci/tls.crt` (Node), or copy it to `/usr/local/share/ca-certificates/idp.crt` and run `update-ca-certificates` (.NET, curl, Go and most others on Debian/Ubuntu images). Turning verification off (`verify=False` in MSAL for Python) also works, but only do that in test configuration.
4. **Listen on 443 if the app uses MSAL's password flow** (`acquire_token_by_username_password`). MSAL sends its user realm request to the authority's host name without the port, so on any other port that request fails. Use `"listen": ":443"` in a container, or map port 443 to IdPify's port. Other MSAL calls keep the port.

Example: [`examples/run-https-self-signed`](../examples/run-https-self-signed/).

## Testing tips

- **Wait instead of sleeping:** [`GET /test/events`](test-api.md#waiting-for-events) with `wait` answers as soon as IdPify has done what the test waits for (a logout token sent, a SCIM request, a CIBA request), or empty when the time is up.
- **Skip the sign-in form in browser tests:** with the test API on, [`POST /test/users/{username}/sign-in`](test-api.md#browser-sign-in) gives a one-time link that signs the browser in; the app's own flow then runs without the form. Keep one test that goes through the form.
- **TOTP in automated tests:** give a user a fixed `totp_secret` in the config and compute the code in your test, or set `test_mode.magic_otp`.
- **Passkeys in automated tests:** use Chrome's virtual authenticator (`WebAuthn.addVirtualAuthenticator` over CDP, or Playwright's CDP session). The full ceremony then runs headlessly against real browser code.
- **WebAuthn needs a secure context:** use `http://localhost` or https. Passkeys are bound to `rp_id`, so pick your hostname early, e.g. `idp.localtest.me` with `tls.self_signed`.
- **SAML with SameSite cookies:** POST-binding requests arrive cross-site without cookies. The IdP stores the request and continues with a same-site GET, so existing sessions still work.
