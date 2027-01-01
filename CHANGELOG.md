# Changelog

What changed in each IdPify release, newest first. IdPify follows semantic versioning from 1.0.0: what counts as a breaking change is in [Versions and upgrades](https://idpify.net/docs/versioning). Each release's files, checksums and container images are on the [releases page](https://github.com/mortenskou/idpify/releases).

## [Unreleased]

### Added

- **Claims parameter:** authorization requests, pushed requests and request objects take OpenID Connect's `claims` parameter: `name`, `preferred_username`, `email`, `email_verified` and `groups` for the ID token or userinfo without their scope, an essential `acr` that requires a second factor as `acr_values=mfa` does, and a requested `sub`. Claims beyond the granted scopes appear on the consent page for clients that ask for consent; a client's `claims_parameter: "scopes"` keeps them within the scopes. Discovery says `claims_parameter_supported: true` (emulated providers' paths ignore the parameter). See [Claims parameter](https://idpify.net/docs/oidc#claims-parameter).
- **Test clock:** `POST /test/clock` with `{"advance": "1h"}` moves IdPify's clock forward, so tests see sessions, codes, refresh tokens and access tokens expire, lockouts end and scheduled key rotations happen without waiting. New tokens and SAML messages carry the moved time; JWTs that apps sign with their own clock (client assertions, request objects, DPoP proofs) are still checked against real time. `GET /test/clock` shows it; `DELETE /test/clock`, `/test/reset` and a restart return to real time. See [Test clock](https://idpify.net/docs/test-api#test-clock).
- **Keycloak profile:** `emulate.profile` `keycloak` with `emulate.keycloak.realm` presents a Keycloak realm: the realm issuer and `/realms/{realm}/protocol/openid-connect/` paths, realm discovery, Keycloak's claims (`realm_access`, `resource_access` from `client_roles`, `azp`, `allowed-origins`, `preferred_username`, `typ`), default scopes, HS512 refresh tokens, Keycloak's error texts, its sign-out rules with a confirmation page and server-side sign-out, refresh tokens that end with their session (offline tokens stay), and SAML with the realm URL as the entity ID. Faults `keycloak_no_audience` and `keycloak_missing_roles`. See [Replacing Keycloak](https://idpify.net/docs/profiles#replacing-keycloak).
- **Mutual TLS (RFC 8705):** `tls.client_certificates` asks every connection for a TLS client certificate on the same port, without requiring one. Clients authenticate with `tls_client_auth` (a certificate from a CA in `tls.client_ca`, matched by subject DN or subject alternative name) or `self_signed_tls_client_auth` (a certificate registered in the `x5c` of one of its keys), and `tls_client_certificate_bound_access_tokens` binds access tokens, and public clients' refresh tokens, to the certificate (`cnf.x5t#S256`), checked at userinfo. In the configuration file, registration, the admin form and the test API (`x5t_s256`); faults `mtls_wrong_x5t` and `mtls_no_cnf`; offered at the Keycloak realm's paths, refused at the other providers'. See [Mutual TLS](https://idpify.net/docs/oidc#mutual-tls).
- **Provisioning cycles and quarantine:** a provisioning target with `cycle_interval` (1m to 24h) runs a full sync on its own each interval, as Entra ID's provisioning cycles do, and follows the test clock. A full sync that gets a 401 or in which more than 40% of the requests fail puts the target in quarantine, as Entra does (reasons `EncounteredQuarantineException` and `EncounteredEscrowProportionThreshold`): regular cycles stop, user changes are held back (`"held": true` in the test API), retries come 6, 12 and 24 hours after the first failure and daily after that, a working sync or Restart provisioning ends it, and after 28 days the target is switched off. `GET /test/provisioning/{target}` and the admin pages show the schedule and the quarantine. See [Cycles and quarantine](https://idpify.net/docs/provisioning#cycles-and-quarantine).
- **Events in the test API:** `GET /test/events` lists what IdPify did (sign-ins, issued tokens, back-channel logout tokens, SAML logout requests, CIBA requests, SCIM requests, outages), filtered by type, user and client, and with `wait` answers as soon as a matching event happens, so tests need not sleep. `GET /test/events/stream` sends them as Server-Sent Events. See [Waiting for events](https://idpify.net/docs/test-api#waiting-for-events).
- **SAML responses through the test API:** `POST /test/saml/response` answers with the signed (and, when the SP asks, encrypted) Response IdPify would send a service provider for a user, with optional `acs_url`, `in_response_to`, `relay_state`, `amr` and `session_index`, built by the same code as a real sign-in so the SP's settings and fault apply. See [SAML responses](https://idpify.net/docs/test-api#saml-responses).
- **Trace context:** a valid W3C `traceparent` on a request puts its trace ID in the request's log lines as `trace_id`, and the calls IdPify makes to apps while handling it (logout tokens, SOAP logout, SCIM, `jwks_uri` and `request_uri` fetches, CIBA pings) continue the trace with a new parent ID and the same `tracestate`. Those calls' own log lines now carry the request's `request_id` too. See [Logging](https://idpify.net/docs/configuration#logging).
- **Logging settings and request IDs:** `log.level` (`debug`, `info`, `warn`, `error`) and `log.format` (`text`, `json`) in the configuration, overridden by `-log-level`/`-log-format` and `IDPIFY_LOG_LEVEL`/`IDPIFY_LOG_FORMAT`. At `debug` every refused request gets a `refused` line with the status, error, description and client. Every answer carries `X-Request-Id` (a safe incoming one is kept), every log line of a request has `request_id`, and the error page shows it. The per-request line gains `request_id` and `client_id` and can be turned off with `log.requests: false`. See [Logging](https://idpify.net/docs/configuration#logging).
- **Browser sign-in through the test API:** `POST /test/users/{username}/sign-in` (with `amr` and `return_to`) gives a one-time link, valid for 60 seconds, that signs a browser in as the user with a normal session, so Playwright and Cypress tests skip the sign-in form while the app's own flow runs. See [Browser sign-in](https://idpify.net/docs/test-api#browser-sign-in).
- **FAPI 2.0 clients:** a client's `fapi` (`2.0` or `2.0-message-signing`; configuration, admin form, test API) makes it follow the FAPI 2.0 Security Profile, and optionally Message Signing. The client must be confidential with `private_key_jwt` or mutual TLS, use https redirect URIs (or loopback IPs) and sign tokens with PS256, ES256 or EdDSA. Its authorization requests must be pushed with PKCE S256, its client assertions addressed to the issuer, its tokens bound with DPoP or its TLS certificate, and its refresh tokens are not rotated; the password grant, the device flow and CIBA are refused. Message Signing adds signed pushed requests and JARM responses. Faults `authz_no_iss` and `authz_wrong_iss` break the authorization response's `iss` for any client. See [FAPI 2.0](https://idpify.net/docs/oidc#fapi-20) and `examples/oidc-fapi2`.

### Changed

- **Gone groups are deleted at the app:** with `provision_groups`, a group that no IdPify user has any more, or that leaves the target's scope, is now deleted with `DELETE /Groups/{id}`, as Entra ID deletes groups that are deleted or leave the scope. Before, it was kept without members.

### Fixed

- **Provisioning log:** a SCIM request that gets no answer in time is always logged as `Timeout: no answer within …`; before, Go's HTTP client sometimes reported it as a bare `context deadline exceeded`.
- **Loopback redirect URIs with any port:** as RFC 8252 section 7.3 requires, a registered `http` redirect URI on `127.0.0.1` or `[::1]` now matches the same URI with any port, so native and command-line apps that listen on a port the system picks can sign in. Everything else about the URI still matches exactly, and `localhost` keeps its port. The emulated providers' paths follow each provider: Entra also ignores the port of `localhost`, Google follows RFC 8252, and Okta, Auth0 and Cognito need the registered port. See [Redirect URIs](https://idpify.net/docs/oidc#redirect-uris).

## [1.4.0] - 2026-12-29

IdPify 1.4.0 adds more signing algorithms and HS256 ID tokens, encrypted ID tokens, signed userinfo and signed authorization responses (JARM), request objects by reference, software statements, token exchange with actor tokens and resource indicators, CIBA user codes and signed requests, Firebase sign-up, and each provider's device flow, so apps can be tested against more of what real providers send and expect.

### Added

- **CIBA user codes and signed requests:** users can have a CIBA user code (`ciba_user_code`, the admin user page, the test API), which clients with `backchannel_user_code_parameter` must send (`missing_user_code`, `invalid_user_code`); `/bc-authorize` accepts signed authentication requests, required for a client with `backchannel_authentication_request_signing_alg`. Both client settings are in the configuration, the admin form, dynamic registration and the test API, and discovery advertises them. See [CIBA](https://idpify.net/docs/oidc#ciba).
- **HS256 ID tokens:** with `HS256` in `signing.algorithms`, a client with `id_token_signed_response_alg` `HS256` gets ID tokens and back-channel logout tokens signed with HMAC-SHA256 keyed with its client secret (at least 32 characters), as OpenID Connect allows and Auth0 offers. Its tokens come back as `id_token_hint` only when the client is set to HS256, checked with its secret. Profiles whose provider has no HS256 ID tokens refuse it. See [HS256 ID tokens](https://idpify.net/docs/signing-keys#hs256-id-tokens).
- **More signing algorithms:** `signing.algorithms` also takes `RS384`, `RS512`, `ES384` and `EdDSA` (Ed25519), each with its own generated or configured key, published in the JWKS and rotated like the others, for ID, access and logout tokens; `at_hash` and `c_hash` use the hash of the ID token's algorithm. Clients may sign assertions, request objects and DPoP proofs with them too, with P-384 and Ed25519 keys. See [Signing algorithms](https://idpify.net/docs/signing-keys#signing-algorithms).
- **Signed authorization responses (JARM):** `response_mode` `query.jwt`, `fragment.jwt`, `form_post.jwt` and `jwt` return the authorization response, errors included, as a signed JWT in one `response` parameter, signed with the client's new `authorization_signed_response_alg` (RS256 by default). Discovery lists the modes at IdPify's own paths; the emulated providers' paths refuse them, as those providers have no JARM. New faults `jarm_expired`, `jarm_wrong_audience`, `jarm_wrong_issuer`, `jarm_bad_signature` and `jarm_alg_none`. See [Signed authorization responses](https://idpify.net/docs/oidc#signed-authorization-responses-jarm).
- **Several previous keys:** `signing.previous_keys` (1 to 5) keeps that many replaced keys per algorithm published after rotations, as Entra ID and Google publish several keys at once. The JWKS, the SAML metadata and logout decryption use them all; the test API's key answers add `older`; with a schedule each previous key retires `keep_previous` after the rotation that replaced it. See [Several previous keys](https://idpify.net/docs/signing-keys#several-previous-keys).
- **Encrypted ID tokens and signed userinfo:** per client, `id_token_encrypted_response_alg` (`RSA-OAEP`, `RSA-OAEP-256`) and `id_token_encrypted_response_enc` (`A128CBC-HS256` by default, `A256CBC-HS512`, `A128GCM`, `A256GCM`) encrypt every ID token as a nested JWE to the client's RSA key with `use` `enc`, which client key sets now accept, and `userinfo_signed_response_alg` makes userinfo a signed JWT. In the configuration, the admin form, registration and the test API; discovery lists them at IdPify's own paths. New faults `id_token_unencrypted`, `id_token_wrong_key`, `userinfo_unsigned` and `userinfo_bad_signature`. See [Encrypted ID tokens and signed userinfo](https://idpify.net/docs/oidc#encrypted-id-tokens-and-signed-userinfo).
- **Firebase sign-up and the older sign-in errors:** with `emulate.firebase.sign_up`, the Identity Toolkit's `accounts:signUp` (`createUserWithEmailAndPassword`) creates, provisions and signs in a user, with Firebase's refusals (`EMAIL_EXISTS`, `WEAK_PASSWORD`, `ADMIN_ONLY_OPERATION` when off, and more). `emulate.firebase.email_enumeration_protection: false` makes failed sign-ins answer `EMAIL_NOT_FOUND` and `INVALID_PASSWORD`, as older Firebase projects do. See [Signing in with the Firebase client SDKs](https://idpify.net/docs/profiles#signing-in-with-the-firebase-client-sdks).
- **Token exchange extras and resource indicators:** RFC 8693 actor tokens give the exchanged token an `act` claim (nested along a chain of APIs, and returned by introspection); subject tokens whose `aud` is an array holding the requester are exchanged; and a `resource` parameter (RFC 8707) names the API at `/authorize`, `/par` and the client credentials, password and token-exchange grants, and is checked when a code or refresh token is redeemed. See [APIs and token exchange](https://idpify.net/docs/oidc#apis-and-token-exchange).
- **Software statements in dynamic registration:** `registration.software_statements` names trusted issuers and their keys; a `software_statement` signed by one of them is verified, its metadata takes precedence over the request's (RFC 7591 section 2.3), and it is returned with `software_id` and `software_version`. Untrusted or invalid statements get `unapproved_software_statement` or `invalid_software_statement`, and `required` makes them mandatory. See [Software statements](https://idpify.net/docs/oidc#software-statements).
- **Request objects by reference:** a client can register `request_uris` (configuration, admin form, test API, dynamic registration); a `request_uri` that is one of them is fetched (no redirects, the outbound timeout, 64 KiB) and checked like a `request` passed by value. Any other `request_uri` that `/par` did not issue is still refused without a fetch, and the emulated providers' paths keep refusing them. Discovery now has `request_uri_parameter_supported: true` and `require_request_uri_registration: true`. See [Request objects by reference](https://idpify.net/docs/oidc#request-objects-by-reference).
- **Device flow as each provider's:** with the device flow on, the device code paths of the Entra, Okta and Auth0 profiles answer with their provider's members (Entra's `message` without `verification_uri_complete`, Okta's and Auth0's `verification_uri_complete` without `message`), and polling refusals at their token paths use their provider's errors and statuses (Entra's `authorization_declined` and `bad_verification_code` with AADSTS codes, Auth0's 403 and 429, Okta's description). The Google profile gains Google's `/device/code` with `verification_url`, 428 and 403 polling answers, its scope limit and a refresh token for every device grant. IdPify's own `/device_authorization` is unchanged. See [The device flow at a provider's paths](https://idpify.net/docs/oidc#the-device-flow-at-a-providers-paths).
- **`alg_hs256_secret` fault:** ID and access tokens signed HS256 with the client's own secret while the client is set to RS256, PS256 or ES256, to test that an app does not accept an HMAC token keyed with its secret. See [Algorithm faults](https://idpify.net/docs/signing-keys#algorithm-faults).

### Fixed

- **Custom claims on the admin user page:** the claims box showed `&`, `<` and `>` as `\u0026`, `\u003c` and `\u003e`; it now shows them as typed. The stored claims were never affected.

## [1.3.0] - 2026-12-18

IdPify 1.3.0 adds scheduled key rotation, client keys from a URL, rate limits and account lockout, Entra's and Google's account picker, and test API calls that change clients and lockout between tests, so a pipeline can test how an app copes with each of these.

### Added

- **Scheduled key rotation:** with `signing.rotation` (`{"every": "24h", "keep_previous": "2h"}`) IdPify rotates its signing keys on its own and retires the previous ones after a grace period, so apps that never refetch the JWKS fail in a long-running test as they would with a hosted provider. The admin overview and the test API show when the next rotation is due. See [Scheduled rotation](https://idpify.net/docs/signing-keys#scheduled-rotation).
- **Rate limits:** endpoints can answer 429 Too Many Requests once a client goes over a number of requests per window, with `Retry-After`, and with Okta's error and headers or Auth0's headers under those profiles, to test an app's back-off. Set them in `rate_limits`, through `/test/rate-limits` or on the new admin page. See [Rate limits](https://idpify.net/docs/faults#rate-limits).
- **Account picker:** under the Entra and Google profiles a browser keeps several signed-in accounts, and the authorization endpoint shows Entra's "Pick an account" or Google's "Choose an account" for `prompt=select_account` or when the request names none of them; `login_hint` picks one, `prompt=none` answers `account_selection_required`, and sign-out ends the account the `id_token_hint` or `logout_hint` names. Under Entra a sign-out that names none of several accounts asks which one, and signed-out accounts stay on the picker; under Google `hd` limits the chooser to one hosted domain. See [Account picker](https://idpify.net/docs/profiles#account-picker-entra-and-google).
- **Account lockout:** with `lockout` (`{"attempts": 5, "duration": "1m"}`) an account is locked for a while after too many wrong passwords, at the sign-in page, the password grant and the Firebase toolkit, with Entra's, Okta's, Auth0's and Firebase's answers under those profiles. Admins unlock it on the user page, tests with `POST /test/users/{username}/unlock`. See [Account lockout](https://idpify.net/docs/faults#account-lockout).
- **Longer repeated lockouts:** with `lockout.max_duration` each lockout after the first lasts twice as long as the one before, up to that limit, as Entra and Cognito lengthen theirs. See [Account lockout](https://idpify.net/docs/faults#account-lockout).
- **Required scopes:** a client's `required_scopes` are shown on the consent page without a checkbox, like `openid`, so an app can mark the scopes it cannot work without. See [Consent](https://idpify.net/docs/oidc#consent).
- **Wildcard origins:** an `allowed_origins` entry may have a subdomain wildcard, as Auth0 allows (`https://*.preview.example.com`), for preview deployments. See [Browser apps (CORS)](https://idpify.net/docs/oidc#browser-apps-cors).
- **Google's older userinfo:** under the Google profile `/oauth2/v2/userinfo` and `/userinfo/v2/me` answer with Google's v2 fields (`id`, `verified_email`, …), which many Google sign-in libraries still read. See [Replacing Google Sign-In](https://idpify.net/docs/profiles#replacing-google-sign-in).
- **Auth0 token profiles:** `emulate.auth0.access_token_profiles` sets an API to Auth0's RFC 9068 token profile (`typ: at+jwt`, no `azp` or `gty`). Auth0's opaque access tokens now survive a restart with `sessions.persist`. See [Replacing Auth0](https://idpify.net/docs/profiles#replacing-auth0).
- **Test API for clients and lockout:** `PATCH /test/clients/{client_id}` changes a client's settings (its fault, consent, required scopes, allowed origins, keys, …) between tests, checked as on the admin form; `PUT` and `DELETE /test/lockout` change or turn off account lockout, `GET /test/lockout` lists locked accounts, and `POST /test/users/{username}/lock` locks an account as too many wrong passwords would. `/test/reset` restores the configured settings. See [Test API](https://idpify.net/docs/test-api).
- **Client keys from a URL:** a client can name a `jwks_uri` instead of pasting `jwks`, in the configuration, on the admin form and in registration. IdPify fetches the set when needed, keeps it for 5 minutes and fetches again when an app signs with a new key, so apps that rotate their own keys can be tested. See [Keys from a URL](https://idpify.net/docs/oidc#keys-from-a-url).

### Changed

- **Auth0 access tokens are `typ: JWT`:** under the Auth0 profile JWT access tokens now have the header `typ: JWT`, as with Auth0's default token profile, instead of `at+jwt`. An app that requires `at+jwt` sets its API to `rfc9068` in `emulate.auth0.access_token_profiles`. ID tokens and userinfo under the profile no longer carry a custom `jti` claim, which Auth0 restricts.

## [1.2.0] - 2026-12-15

IdPify 1.2.0 adds `client_secret_jwt` client authentication, and makes the Google and Firebase profiles refuse client algorithms Google never uses.

### Added

- **`client_secret_jwt` client authentication,** as Okta offers it: a client sends a `client_assertion` MACed with its secret (HS256) instead of the secret. Set `token_endpoint_auth_method` to `client_secret_jwt` in the configuration, choose "Client secret JWT" on the admin form, or register with it. The secret must be at least 32 characters. See [Secret-signed assertions](https://idpify.net/docs/oidc#secret-signed-assertions).

### Changed

- **Google and Firebase clients use RS256.** Under these profiles a client set to PS256 or ES256 got tokens that no Google library could verify. The config file, the admin form, registration and startup now refuse such a client, and Google's discovery lists only RS256. A configuration with one no longer starts: remove the client's `id_token_signed_response_alg` and `access_token_signed_response_alg`, or set them to `RS256`. See [Replacing Google Sign-In](https://idpify.net/docs/profiles#replacing-google-sign-in).

### Documentation

- [Known limitations](https://idpify.net/docs/limitations) no longer says provisioning lacks `manager`, which 1.1.0 added.

## [1.1.0] - 2026-12-14

IdPify 1.1.0 adds outages, so you can test how your app copes with a provider that is slow or down, and follows Entra ID more closely for large group memberships and SCIM provisioning.

### Added

- **Outages:** make discovery, the key set, the token, userinfo, introspection, revocation, PAR or device authorization endpoint, or the SAML metadata, slow (`delay`), answer 500 to 504 (`status`, with an optional `Retry-After`), drop the connection (`drop`), never answer (`hang`, at most 5 minutes) or send a cut-off answer (`garbage`). An outage covers the emulation profile's paths for the same endpoint, can be limited to one client and to a number of requests, and is started through the test API (`/test/outages`), an **Outages** page in the admin UI, or `outages` in the configuration file. See [Security testing with faults](https://idpify.net/docs/faults).
- **Entra ID groups overage:** under the Entra profile, a user in more than 200 groups gets Entra's `_claim_names` and `_claim_sources` pointer to Microsoft Graph in the ID token instead of `groups`; more than 5 groups in a token returned by the authorization endpoint gives `hasgroups: true`, and more than 150 in a SAML assertion gives the `groups.link` attribute. The new Entra fault `entra_groups_overage` gives the overage form for any user with groups. See [Replacing Entra ID](https://idpify.net/docs/profiles).
- **`empty_groups`**, a client setting: users without groups get `"groups": []` instead of no claim, to test that an app handles both.
- **SCIM:** users are sent with `title` (from the `job_title` claim) and the enterprise `manager` (from a `manager` claim naming the manager's username, as a reference to the manager's resource in the app once the manager is there), as in Entra's default mapping. A new target setting, `external_id`, chooses what `externalId` carries. See [Provisioning (SCIM)](https://idpify.net/docs/provisioning).
- This changelog. It is packed in the release archives, and a release without hand-written notes shows its section as the release notes.

### Changed

- **SCIM `externalId` is the mail nickname by default,** as in Entra's default mapping: the user's `mail_nickname` claim, else the username up to its `@`. It was the user ID (Entra's object ID under the Entra profile); set `"external_id": "object_id"` on a target to keep that. Users already provisioned get one PATCH replacing `externalId` on their next change.
- Under the Entra profile, the overage rules above apply to existing users with that many groups, as they do in Entra.

### Fixed

- On phones, the admin UI's top navigation keeps the current page's item in view.

## [1.0.1] - 2026-12-13

A patch release for Windows users of the release archives.

### Fixed

- **A double-clicked `idpify.exe` no longer vanishes.** Started from Explorer, IdPify runs in a console window of its own, which Windows closed as soon as IdPify stopped, so an error such as a missing `config.json` was never seen. Now the window stays open with the message until you press Enter. Started from a terminal, in scripts and CI, and on Linux and macOS, nothing changes.

### Documentation

- The README shows how to check, unpack and start the Windows binary in PowerShell, and how to start any release binary with `config.example.json`.
- Windows SmartScreen and macOS warn about the unsigned release binaries; the README and [Troubleshooting](https://idpify.net/docs/troubleshooting) explain how to allow them after checking the checksum.

## [1.0.0] - 2026-12-13

The first stable release: an identity provider for testing, CI and development, in one Go binary or container image with no third-party dependencies, set up by one JSON file.

- **OpenID Connect and OAuth 2.0:** authorization code with PKCE, implicit and hybrid flows, PAR and signed requests, DPoP, the device flow, CIBA, token exchange (including Entra's on-behalf-of), refresh tokens, introspection, revocation, dynamic client registration, and front- and back-channel logout.
- **SAML 2.0:** SP- and IdP-initiated sign-in over Redirect and POST, signed and encrypted assertions, and Single Logout over the front channel and SOAP.
- **Sign-in like the real thing:** passwords, TOTP and passkeys, MFA per user, app or request, step-up and consent.
- **Emulation profiles** for Microsoft Entra ID, Amazon Cognito, Okta, Auth0, Google and Firebase.
- **Fault injection** for tokens and SAML responses, **SCIM 2.0 provisioning**, a **test API** for CI, and an **admin UI**.
