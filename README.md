# IdPify

> [!WARNING]
> **IdPify is a test identity provider, not for production.** It can issue tokens without a password when test mode is on, ships with weak example settings and has no rate limiting or account lockout unless you configure them to test against. Use it for testing, CI and development only, and never point real users or production apps at it.

IdPify is an identity provider for end-to-end tests of apps that use **OpenID Connect / OAuth 2.0** or **SAML 2.0**. Users sign in with a **password, TOTP or a passkey (WebAuthn)**, an **admin web UI** manages everything, and IdPify can break its own answers on purpose so you can check that your app refuses bad tokens.

It is one Go binary with **zero third-party dependencies** (only the Go standard library, plus plain HTML, CSS and JS), set up by one JSON file, with its state in one JSON file or in memory. The packages GitHub's dependency graph lists belong to the [examples](examples/) and the cross-check tool, not to IdPify.

- **OIDC and OAuth 2.0:** code flow with PKCE, refresh tokens, client credentials, device flow, CIBA, token exchange, PAR, signed request objects, signed authorization responses (JARM), encrypted ID tokens and signed userinfo, `private_key_jwt` and `client_secret_jwt`, mutual TLS, DPoP, FAPI 2.0 clients, CORS for browser apps, back- and front-channel logout.
- **SAML 2.0:** SP- and IdP-initiated SSO, signed and encrypted assertions, Single Logout over the Redirect, POST and SOAP bindings.
- **Emulation profiles** for Entra ID, Amazon Cognito, Okta, Auth0, Google Sign-In, Firebase Authentication, Keycloak, Sign in with Apple, Azure AD B2C, Entra External ID, AD FS and GitHub: their issuers, paths and claims, so an app set up for one of them can be tested against IdPify. This is protocol compatibility for testing; IdPify is not affiliated with any of these providers.
- **SCIM 2.0 provisioning** to your app, as Entra ID does it.
- **Fault injection, outages, a test API and reproducible setups** for CI: broken tokens and assertions, and endpoints that are slow, answer 5xx or stop answering.

## Contents

- [Why IdPify](#why-idpify)
- [Install](#install)
  - [Requirements](#requirements)
  - [Download a release](#download-a-release)
  - [Docker image](#docker-image)
  - [With Go](#with-go)
  - [From source](#from-source)
  - [Build the Docker image yourself](#build-the-docker-image-yourself)
- [Quick start](#quick-start)
- [Connect your app](#connect-your-app)
- [Documentation](#documentation)
- [Examples](#examples)
- [Security testing in CI](#security-testing-in-ci)
- [Contributions](#contributions)
- [Security](#security)
- [License](#license)

## Why IdPify

Testing sign-in against a real hosted identity provider is slow and brittle: shared tenants, MFA prompts, rate limits, and no way to make it send a bad token. IdPify runs next to your app, in CI or on a developer machine, starts from a config file, and does what your test tells it to.

Use it to:

- run end-to-end sign-in tests in CI without a real tenant or real accounts;
- give tests fixed users, IDs, signing keys and TOTP seeds, so results don't change between runs;
- prove that your app refuses expired, misaddressed, unsigned or forged tokens and assertions ([Security testing in CI](#security-testing-in-ci));
- test an app built for Entra ID, Cognito, Okta, Auth0, Google, Firebase, a Keycloak realm, Sign in with Apple, Azure AD B2C, AD FS or GitHub with only its URLs changed ([Emulation profiles](docs/profiles.md));
- try flows that are hard to set up elsewhere: key rotation, back-channel and SOAP logout, DPoP, CIBA, SCIM.

Don't use it in production, for load tests (clear errors matter more to it than throughput), or as evidence of conformance: it is not certified against any specification.

## Install

### Requirements

- **Go 1.27.5 or newer** to build from source. Nothing else: no database, no Node, no C compiler.
- Or **Docker**, if you'd rather not install Go.
- A modern browser for the web UI. Passkeys need a secure context: `http://localhost` or https.

### Download a release

Each [release](https://github.com/mortenskou/idpify/releases) has archives for Linux, macOS and Windows on amd64 and arm64 (`idpify_<version>_<os>_<arch>.tar.gz`, `.zip` for Windows), each with the binary, `LICENSE`, `README.md`, the [`docs`](docs/) pages and `config.example.json`. Check the download against the release's checksum file:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf idpify_1.2.3_linux_amd64.tar.gz
./idpify_1.2.3_linux_amd64/idpify -version
```

To start it, copy `config.example.json` to `config.json`, change the passwords in it, and run `idpify` in that folder (or pass `-config` with the file's path). The admin UI is then at http://localhost:8080.

On Windows, in PowerShell (compare the hash with the file's line in `SHA256SUMS`):

```powershell
(Get-FileHash idpify_1.2.3_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
Expand-Archive idpify_1.2.3_windows_amd64.zip -DestinationPath .
cd idpify_1.2.3_windows_amd64
Unblock-File .\idpify.exe
Copy-Item config.example.json config.json
.\idpify.exe
```

Double-clicking `idpify.exe` works too: it opens a console window, and if IdPify stops with an error, such as a missing `config.json`, the window stays open with the message until you press Enter (from 1.0.1; 1.0.0 closes it at once).

The binaries are not code-signed. Downloaded with a browser, Windows says "Windows protected your PC" (SmartScreen) and macOS says it cannot verify the app. After checking the checksum, allow it once: on Windows with `Unblock-File` as above, or **More info → Run anyway**; on macOS with `xattr -d com.apple.quarantine ./idpify`. The Docker image and `go install` don't get this warning.

The binaries are static; they need nothing else installed. Example: [`examples/run-binary`](examples/run-binary/).

### Docker image

```sh
docker run --rm -p 8080:8080 -v "$PWD":/idp ghcr.io/mortenskou/idpify:1.2.3
```

This reads `config.json` from the current folder. Without a file, pass the configuration in `IDPIFY_CONFIG` instead (see [Configuration in an environment variable](docs/configuration.md#configuration-in-an-environment-variable)):

```sh
docker run --rm -p 8080:8080 \
  -e IDPIFY_CONFIG='{"admin": {"username": "admin", "password": "change-me-now"}, "in_memory": true}' \
  ghcr.io/mortenskou/idpify:1.2.3
```

Examples: [`examples/run-docker`](examples/run-docker/), and [`examples/run-compose-oauth2-proxy`](examples/run-compose-oauth2-proxy/) with an app behind oauth2-proxy.

Image tags: `1.2.3` for one version, `1.2` for the newest patch of a line, `latest` for the newest release. Pre-releases (such as `1.3.0-rc.1`) are tagged only with their full version. The image is for linux/amd64 and linux/arm64. Which upgrades are safe is under [Versions and upgrades](docs/versioning.md).

### With Go

```sh
go install github.com/mortenskou/idpify@latest
idpify -version
```

This puts `idpify` in `$(go env GOPATH)/bin`. Use a tag such as `@v1.2.0` instead of `@latest` for a fixed version; the binary then reports that version (`idpify 1.2.0`). Every build names its version in `-version` and in the "idpify listening" line it logs at start, so `docker logs` shows which build is running.

### From source

```sh
git clone https://github.com/mortenskou/idpify.git
cd idpify
CGO_ENABLED=0 go build -trimpath -o idpify .
```

This produces one self-contained binary (templates, CSS and JS are embedded). Copy it wherever you like. `-trimpath` keeps your local paths out of the binary. To stamp a version into it:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=1.0.0" -o idpify .
./idpify -version
```

Or, with `make`, `make build`: the same flags, with the version taken from git (the tag on a tagged commit, otherwise `git describe`); `make version` shows it and `VERSION=...` overrides it.

### Build the Docker image yourself

```sh
docker build --build-arg VERSION=dev -t idpify .
```

The image contains only the binary. Its working directory is `/idp` and its entrypoint passes no flags, so it reads `/idp/config.json`, or `IDPIFY_CONFIG` when that is set, and, with the default `data_dir`, writes its state to `/idp/data`. Arguments after the image name are flags: `-config /idp/other.json` selects another file.

## Quick start

```sh
cp config.example.json config.json   # then edit the admin password
./idpify -config config.json         # or: go run . -config config.json
```

With Docker, run it from the folder that holds your `config.json`:

```sh
docker run --rm -p 8080:8080 -v "$PWD":/idp ghcr.io/mortenskou/idpify:latest
```

Then open <http://localhost:8080/admin> and sign in with the admin from `config.json` (`admin` / `change-me-now` in the example).

The example config also creates a few things to play with:

| What | Details |
|---|---|
| User `alice` | Password `alice-password`, no MFA |
| User `bob` | Password `bob-password`, MFA required, fixed TOTP seed `JBSWY3DPEHPK3PXP` |
| OIDC client `demo-app` | Confidential, secret `demo-secret`, redirect URI `http://localhost:3000/callback` |
| OIDC client `demo-spa` | Public (PKCE), MFA required, redirect URI `http://localhost:5173/callback` |
| SAML SP "Demo SAML app" | Entity ID `http://localhost:4000/saml/metadata`, ACS `http://localhost:4000/saml/acs` |

Command-line flags:

| Flag | Purpose |
|---|---|
| `-config <path>` | Path to the JSON config file (default `config.json`). Not together with [`IDPIFY_CONFIG`](docs/configuration.md#configuration-in-an-environment-variable). |
| `-log-level <level>` | `debug`, `info`, `warn` or `error`; overrides `IDPIFY_LOG_LEVEL` and [`log.level`](docs/configuration.md#logging). |
| `-log-format <format>` | `text` or `json`; overrides `IDPIFY_LOG_FORMAT` and `log.format`. |
| `-version` | Print the version and exit. |

Stop the server with Ctrl+C or `SIGTERM`; it shuts down gracefully. `GET /healthz` answers `ok` for readiness checks.

Next: [connect your app](#connect-your-app), or jump to a [quick start for your use case](docs/quick-starts.md).

## Connect your app

### 1. Choose the issuer

`issuer` is the public base URL that browsers and your app use to reach IdPify. It becomes the OIDC issuer and the SAML entity ID, and it is baked into tokens, metadata and passkeys, so decide it early.

- Local development: `http://localhost:8080` works as is.
- Another hostname, or passkeys on a non-localhost name: use https. Set `"tls": {"self_signed": true}` to have IdPify generate a certificate for the issuer's host, or point `tls.cert` and `tls.key` at your own files. A name like `idp.localtest.me` resolves to 127.0.0.1 without touching `/etc/hosts`.
- `listen` is the local address to bind (default `:8080`). It can differ from the issuer's port when a proxy or port mapping sits in between.

### 2. Register your app

Either add it to `config.json` under `clients` (OIDC) or `service_providers` (SAML), or create it in the admin UI. Seed entries from the config are created only if they don't already exist, so later edits in the UI are kept (unless `seed_mode` is `overwrite`, see [Configuration](docs/configuration.md)).

**OIDC apps** (clients) need these values:

| Setting in your app | Value |
|---|---|
| Issuer / authority | the `issuer` URL |
| Discovery document | `<issuer>/.well-known/openid-configuration` |
| Client ID and secret | as registered (public clients have no secret and use PKCE) |
| Redirect URI | must match one of the client's registered redirect URIs exactly |
| Scope | add `offline_access` if your app needs a [refresh token](docs/oidc.md#refresh-tokens) |

**SAML apps** (service providers, SPs) need these values:

| Setting in your app | Value |
|---|---|
| IdP metadata | `<issuer>/saml/metadata` (contains everything below) |
| IdP entity ID | the `issuer` URL |
| Single sign-on URL | `<issuer>/saml/sso` (HTTP-Redirect or HTTP-POST) |
| Single logout URL | `<issuer>/saml/slo` |
| Signing certificate | in the metadata; also stored as `signing_cert.pem` in the data directory |

On the IdPify side, the quickest way to register a SAML app is to paste its SP metadata XML into the admin UI. That fills in the ACS and SLO endpoints and the certificates.

### 3. Create test users

Add them under `users` in the config, or in the admin UI. For automated tests, give a user a fixed `totp_secret` so your test can compute codes, or set `test_mode.magic_otp`.

### 4. Decide what should persist

- **Default:** users, clients, SPs and the signing key are kept in `data_dir` (`store.json`, `signing_key.pem`, `signing_cert.pem`, plus `tls_cert.pem` and `tls_key.pem` when `tls.self_signed` is on). Keep that folder between runs if your app pins the IdP's signing certificate.
- **`"in_memory": true`:** nothing is written to disk and every start is a clean slate built from the config. Good for CI. The signing key changes on every start, so have your app read it from the JWKS or the SAML metadata rather than pinning it.
- **Sessions and refresh tokens** are in memory by default, so a restart signs everyone out. To test how your app copes with an IdP that restarts, set `"sessions": {"persist": true}`: see [Sessions across restarts](docs/configuration.md#sessions-across-restarts).

## Documentation

The details are in [`docs`](docs/), one page per topic:

- [Quick starts by use case](docs/quick-starts.md): the shortest path for an OIDC web app in CI, a single-page app, a SAML service provider, replacing a hosted identity provider, SCIM provisioning, and the device flow and CIBA.
- [Configuration](docs/configuration.md): every key of the configuration file, users, clients and service providers, `${NAME}` environment variables, `IDPIFY_CONFIG`, `seed_mode`, TLS, and sessions across restarts.
- [OpenID Connect and OAuth 2.0](docs/oidc.md): refresh tokens, consent, implicit and hybrid flows, `private_key_jwt`, signed request objects, PAR, signed authorization responses (JARM), encrypted ID tokens and signed userinfo, DPoP, mutual TLS, FAPI 2.0, CORS, APIs and token exchange, dynamic registration, the device flow, CIBA, back- and front-channel logout.
- [SAML 2.0](docs/saml.md): encrypted NameIDs and attributes, and SOAP Single Logout.
- [Emulation profiles](docs/profiles.md): replacing Entra ID, Amazon Cognito, Okta, Auth0, Google Sign-In, Firebase Authentication, Keycloak, Sign in with Apple, Azure AD B2C, AD FS and GitHub, with each profile's paths, claims, faults and library settings.
- [Signing keys](docs/signing-keys.md): rotating the key, the other signing algorithms (PS256, ES256, RS384, RS512, ES384, EdDSA, HS256), and the algorithm faults.
- [Provisioning (SCIM)](docs/provisioning.md): SCIM 2.0 targets, what is sent when, Entra's PATCH style, faults and the request log.
- [Test API](docs/test-api.md): the test-mode password grant, and reset, tokens without a browser, key rotation, CIBA answers and revoking a user's sessions over HTTP.
- [Security testing with faults](docs/faults.md): every fault, what your app must do about it, outages (slow or unavailable endpoints), and a CI sketch.
- [Running in CI](docs/ci.md): a reproducible setup, service containers, HTTPS in CI and testing tips.
- [Features, endpoints and standards](docs/reference.md): the full feature list (including the admin UI), every root endpoint, and the specifications IdPify implements.
- [Versions and upgrades](docs/versioning.md): what a version number promises, what counts as a breaking change, pre-releases.
- [Changelog](CHANGELOG.md): what changed in each release.
- [Known limitations](docs/limitations.md): what IdPify does not do.
- [Troubleshooting](docs/troubleshooting.md): common errors and what to do about them.
- [Development](docs/development.md): the project layout, how SAML signing works without an XML library, adding an emulation profile, and the tests.

## Examples

The [`examples`](examples/README.md) folder has small, complete examples, each with the files to copy and a script that checks the result: running the binary, the image and Docker Compose; pipelines for any CI, GitHub Actions, GitLab CI and Azure Pipelines; security tests against every fault; the protocols one by one; and each emulation profile with its provider's library. The repository runs them against every change, so they work with the version they name.

## Security testing in CI

An app that skips signature, issuer or audience checks still signs users in, so happy-path tests don't show that it checks anything. A fault makes IdPify send one specific broken token or response, correct in every other way, so a test can assert that the app refuses it.

- A fault is set per client (`fault` in [`clients[]`](docs/configuration.md#clients)) or per SP (`fault` in [`service_providers[]`](docs/configuration.md#service-providers)), in the config file or on the admin form. Empty means correct behaviour.
- A client has one fault at a time. Seed one client per fault next to the normal one, or set a single client's fault per CI job from an environment variable.
- A client's fault applies to every way it gets tokens: the browser flows, refresh, the device flow, CIBA, token exchange, the test-mode password grant and `/test/token`. The logout, front-channel and ping faults break only that message and leave tokens alone.
- The test passes when the app refuses: an error page and no session, or a 401 from the API.
- [Outages](docs/faults.md#outages) test the other kind of failure: discovery, the key set, the token endpoint or another endpoint answering late, with a 5xx, a dropped or hanging connection, or a cut-off body. The test passes when the app shows a clean error and recovers once the outage ends.

Every fault, what your app must do about it, and a CI sketch are in [Security testing with faults](docs/faults.md).

## Contributions

IdPify is a spare-time project, and it doesn't take contributions: please don't open pull requests. You're welcome to fork it under the [MIT license](LICENSE) and change it for your own needs: the workflow and rules are in [CLAUDE.md](CLAUDE.md), the layout and tests in [Development](docs/development.md).

## Security

IdPify is for testing only. To report a vulnerability, see [SECURITY.md](SECURITY.md); please don't open a public issue.

## License

MIT. See [LICENSE](LICENSE).
