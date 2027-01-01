# Threat model: IdPify
<!-- threat-model-format: 1 -->

Written from `SECURITY.md`, `CLAUDE.md`, `README.md`, `docs/` and the code, and confirmed by the owner; updated for 1.5.

## System
A test identity provider (OIDC/OAuth 2.0 server, SAML 2.0 IdP) for end-to-end tests, CI and development: one Go
binary or container image, configured by one JSON file or `IDPIFY_CONFIG`, state in one JSON file or in memory. It
runs next to the apps under test, also in shared test environments (stated); never on the internet or with real
accounts (`SECURITY.md`). It deliberately offers test switches, faults and provider emulations that a production IdP
would not; those are features when configured (see Not wanted). Tests, `testdata/`, `examples/`, `tools/`,
`openspec/` and the `design-system/` reference files do not ship; `.github/workflows` builds and publishes releases.

## Principals
- P1 Network peer without credentials (a test network, a CI runner, or a page on another site driving the user's
  browser). Controls: every request to the public endpoints, profile routes, `/register` when open and the two keyless
  test paths; cross-site navigations and form posts; TLS client certificates. Trusted for: nothing.
- P2 Relying party / service provider: holds a client secret, private key, TLS client certificate or SP certificate.
  Controls: request parameters, request objects, assertions, DPoP proofs, SAML and SOAP messages, and (with
  registration) its metadata and URLs. Trusted for: tokens for itself and its users, never another client's.
- P3 End user (non-admin): credentials, factors, consent, account-page actions, device and CIBA approvals. Trusted
  for: their own account and sessions only.
- P4 Outbound peers (SCIM, back-channel logout, CIBA ping, SOAP SLO, `jwks_uri`, `request_uri`): their answers only.
- P5 Test harness with `test_mode.api_key`: everything `/test/*` offers (reset, tokens, sign-in links, test clock,
  keys, users in bulk, clients, outages, rate limits, lockout, events, export with credentials, snapshots, CIBA).
- P6 Admin user (web UI): every change the UI offers, including export, snapshots, bulk users and outages.
- P7 Operator: the configuration, environment, data directory, TLS, profile, test switches, faults and the
  password hashing cost. Fully trusted.

Deployment facts: single tenant, one emulation profile per server; reachable only from a private test network or
localhost (stated); over https, usually with the self-signed certificate (stated; plain http is possible but
not the intended setup); no reverse proxy unless `trust_proxy` is set; test switches, registration, device flow,
CIBA, TLS client certificates, rate limits, lockout, outages and persisted sessions are off unless configured.

## Assets
- A1 Signing keys (RS256 always; PS256, ES256, RS384, RS512, ES384, EdDSA when enabled; Keycloak's HS512 refresh key)
  and the SAML signing/encryption key.
- A2 Session cookies, CSRF tokens, flow state, authorization and device codes, CIBA `auth_req_id`s, refresh tokens,
  opaque access tokens, pushed request URIs, browser sign-in links.
- A3 User credentials and factors: password hashes, TOTP secrets, passkey credentials, consent records.
- A4 Client secrets, registration access tokens, `test_mode.api_key`, SCIM bearer tokens; exports with credentials
  and snapshots, which hold A2-A4.
- A5 Issued ID/access tokens and SAML assertions: whoever forges or steals one signs in to an app as a user.
- A6 Integrity of the store (`state.json`) and the admin flag of accounts.
- A7 The network position of the IdP host: outbound requests it can be made to send.

## Wanted
- W1 A token, code, assertion or session of one client/SP/user that another can obtain or redeem (code injection,
  redirect or `RelayState` tricks, a PKCE, DPoP or certificate binding bypassed, a FAPI rule skipped, a wrong
  audience accepted). Where: S2, S3, S5.
- W2 A way around a signature, certificate or XML parsing check (signature wrapping, XXE, DTDs, key taken from the
  message, algorithm confusion, `none`/HMAC accepted, a client certificate accepted outside its chain or key).
  Where: S2, S3, S4. Why: stated in `SECURITY.md`.
- W3 CSRF, open redirect, cross-site scripting, clickjacking or path traversal on the web UI and the protocol
  endpoints. Where: S1, S2, S3, S6. Why: stated in `SECURITY.md`.
- W4 A test switch, fault, outage or rate limit that works while off or for a client that did not choose it, or a
  profile behaviour outside its surface. Where: S2, S5, S7. Why: `SECURITY.md`.
- W5 Secrets or tokens leaking into logs, errors, pages or responses (an export without credentials carrying one, an
  upload or import reading the server's environment or files). Where: all.
- W6 Sign-in bypass: a second factor, step-up, consent, enrollment gate, lockout, disabled user or ended
  session/grant that is skipped or still accepted. Where: S1, S2, S5.
- W7 A non-admin user or an unauthenticated peer changing configuration, users or keys, or a client making
  IdPify send requests to addresses that only the IdP host can reach without registration being open. Where: S6, S7, S8.

## Not wanted
- N1 The test API and the test-mode password grant issuing tokens without a sign-in page once configured.
  Reason: feature for testing. Source: `SECURITY.md`.
- N2 Fault injection breaking tokens and responses for the client or SP that has the fault set. Reason: feature.
  Source: `SECURITY.md`.
- N3 `test_mode.magic_otp` and `test_mode.show_totp_codes` when set. Reason: feature. Source: `SECURITY.md`.
- N4 The self-signed TLS certificate and `config.example.json`'s example passwords. Reason: accepted. Source:
  `SECURITY.md`.
- N5 No rate limiting and no account lockout unless configured for a test (password guessing, TOTP guessing, request
  floods). Reason: accepted. Source: `SECURITY.md`.
- N6 Problems that need IdPify reachable from the internet or holding real accounts. Reason: out of the deployment
  model. Source: `SECURITY.md`.
- N7 Actions of P5, P6 or P7 within their documented powers (admin actions without step-up, a sign-in link for any
  account, the test clock). Reason: trusted. Source: `CLAUDE.md`, `SECURITY.md`, `docs/test-api.md` ("Mind the key").
- N8 Open registration (no `initial_access_token`) letting anyone create clients, with URLs IdPify later fetches or
  posts to. Reason: documented, warned at start. Source: `register.go` `registrationRoutes`, `docs/oidc.md`.
- N9 Documented limitations (`docs/limitations.md`), unless they break an invariant below. Source: the docs.
- N10 A profile reproducing its provider's weaker behaviour at its own surface (Auth0's `SameSite=None` cookie,
  Google's unauthenticated revocation, Keycloak's HS512 refresh tokens, non-expiring GitHub tokens), and loopback
  redirect URIs on any port (RFC 8252). Reason: mirror the real providers. Source: `docs/profiles.md`, `docs/oidc.md`.
- N11 Configured outages, rate limits and lockouts. Reason: availability faults for tests. Source: `docs/faults.md`.
- N12 Exports with credentials, snapshots and imports carrying hashes, TOTP seeds, passkeys, secrets and sessions for
  P5 and P6. Reason: feature. Source: `docs/test-api.md` ("Mind the contents"), `docs/configuration.md`.
- N13 A lowered `password_hashing.iterations` set by P7 (warned). Reason: feature. Source: `docs/configuration.md`.
- N14 The keyless `GET /test/openapi.json` and `GET /test/sign-in/{token}` (the token is the credential). Reason: by
  design. Source: `docs/test-api.md`.

## Validation
- V1 A finding names the request, the principal (P1-P4) that sends it, the configuration it needs (which switches,
  profile and client settings), and the handler path to the operation, with file and line.
- V2 A finding that needs a test switch, fault or profile must show it working while that switch is off, for a client
  or SP that did not choose it, or outside the profile's surface; otherwise N1-N3 and N10-N11 apply.
- V3 A denial of service counts only when one unauthenticated request or a small number of them (P1) causes CPU,
  memory or disk use far above the request size despite the documented limits (G1, `saml.MaxMessage`, `maxDepth`,
  the 64 KiB outbound answers); request floods are N5.
- V4 Crypto/format findings are checked against an independent implementation (`tools/crosscheck/run.sh`, the
  `testdata/` generators); behaviour with the e2e tests (`go test ./...`).

## Surfaces
### S1 Sign-in pipeline, sessions and account self-service
- paths: `internal/server/login.go`, `internal/server/account*.go`, `internal/server/server.go`, `internal/server/persist.go`, `internal/server/revoke_sessions.go`, `internal/server/lockout.go`, `internal/server/hashing.go`, `internal/totp/**`, `internal/webauthn/**`, `internal/cbor/**`, `internal/qr/**`, `internal/server/web/**`
- reached by: P1, P3
- input: credentials, TOTP codes, WebAuthn data and CBOR, flow IDs, return paths, cookies, CSRF tokens.
- invariants:
  - I1 Every POST under `/account` and `/admin` checks the session's CSRF token in constant time. Enforced:
    `internal/server/server.go` `requireUser`, `checkCSRF`.
  - I2 Redirects after sign-in go only to a local path with one leading `/`, no backslash and no control character.
    Enforced: `internal/server/server.go` `safeReturn`.
  - I3 A second factor is required exactly when the user, client/SP policy or request asks for one; enrollment is
    offered only when no usable factor remains. Enforced: `internal/server/login.go` `needsSecondFactor`, `enrollFlow`.
  - I4 Changing, adding or removing a factor on the account page needs a step-up for a session without `mfa`.
    Enforced: `internal/server/account.go` `factorStepUp`.
  - I5 TOTP codes are not accepted twice (last step recorded) and a factor use whose record fails is refused.
    Enforced: `internal/totp/totp.go` `Validate`, `internal/server/login.go` `checkTOTP`.
  - I6 Passkey assertions check challenge, origin, RP ID hash, user presence/verification and signature.
    Enforced: `internal/webauthn/webauthn.go` `VerifyAssertion`, `checkClientData`, `checkRPIDHash`.
  - I7 Responses carry the strict CSP (`script-src 'self'`, `frame-ancestors 'none'`) and `X-Frame-Options: DENY`;
    only the web-message page names one framing origin. Enforced: `internal/server/server.go` `middleware`,
    `cspFramableBy`.
  - I7a A sign-in attempt belongs to one account and a step-up ends with its session. Enforced:
    `internal/server/login.go` `handleLoginPassword`, `stepUpLive`, `flowForPost`.
  - I35 Every password check goes through the lockout check; every refused check (an unknown user, a user without a password, a locked account) costs one hash at the configured cost.
    Enforced: `internal/server/lockout.go` `checkPassword`, `internal/server/hashing.go` `dummyCheck`.
- sinks: session creation, store writes of factors, HTML templates.

### S2 OIDC/OAuth 2.0 endpoints
- paths: `internal/server/oidc.go`, `internal/server/clientauth.go`, `internal/server/requestobject.go`, `internal/server/par.go`, `internal/server/consent.go`, `internal/server/claims.go`, `internal/server/device.go`, `internal/server/ciba.go`, `internal/server/poll.go`, `internal/server/dpop.go`, `internal/server/mtls.go`, `internal/server/fapi.go`, `internal/server/jarm.go`, `internal/server/encryption.go`, `internal/server/resource.go`, `internal/server/idtokenhint.go`, `internal/server/jwksuri.go`, `internal/server/cors.go`, `internal/server/exchange.go`, `internal/server/opaque.go`, `internal/server/jsonform.go`, `internal/server/register.go`, `internal/server/softwarestatement.go`, `internal/server/backchannel.go`, `internal/server/frontchannel.go`, `internal/mtls/**`
- reached by: P1, P2, P3
- input: authorization and token requests, request objects, client credentials, assertions and certificates, DPoP
  proofs, bearer tokens, `Origin` headers, registration metadata and software statements.
- invariants:
  - I8 Every authorization request (from `/authorize`, `/par` or a request object) passes the same checks before it
    is stored, and redirect URIs are compared exactly with the registered ones (loopback ports aside, N10).
    Enforced: `internal/server/oidc.go` `validateAuthorization`.
  - I9 Every client-authenticating endpoint goes through one function; public clients send no secret; secrets are
    compared in constant time; assertion `jti`s are recorded only after they verify. Enforced:
    `internal/server/clientauth.go` `authenticateClient`, `authenticateAssertion`.
  - I10 Client JWTs are verified only with that client's keys (inline or its registered `jwks_uri`); `none`, HMAC
    (except `client_secret_jwt`), `crit` and header keys are refused. Client and DPoP RSA keys are 2048 to 8192 bits.
    Enforced: `internal/jose/clientkeys.go` `VerifyClientJWT`, `internal/server/jwksuri.go` `verifyClientJWT`.
  - I11 Codes, device codes, CIBA requests, refresh tokens and pushed request URIs are single-use and bound to the
    client that got them; PKCE, DPoP and certificate bindings are checked after the code is taken. Enforced:
    `internal/server/oidc.go` `handleToken`, `internal/server/poll.go`, `internal/server/par.go`.
  - I12 DPoP proofs check `htm`, `htu`, `iat`, `ath`, nonce and `jti`, and record the `jti` last. Enforced:
    `internal/jose/dpop.go` `VerifyDPoPProof`, `internal/server/dpop.go` `checkDPoP`.
  - I13 Access, ID and refresh tokens are built only in `buildTokens`; faults apply only to the client that has
    them; the password grant and the test API are off unless configured. Enforced: `internal/server/oidc.go`
    `buildTokens`, `handleToken`.
  - I14 CORS answers name only origins a client allows, never with credentials. Enforced: `internal/server/cors.go`
    `corsClient`, `clientAllowsOrigin`, `webOriginAllowed`.
  - I15 Token exchange accepts only a user access token addressed to the requester and checks consent. Enforced:
    `internal/server/exchange.go`.
  - I15a A stored authorization request is answered only while its client still exists and still has the stored
    redirect URI. Enforced: `internal/server/oidc.go` `redirectRegistered`.
  - I15b Grants hold `Server.issuing` for reading, revocations for writing. Enforced: `oidc.go` `handleToken`.
  - I15c Profile hooks never change `auth_time`. Enforced: `TestProfileFaultsKeepAuthTime`.
  - I16 Front-channel logout URIs are plain hosts only, checked again when frames are built. Enforced:
    `internal/config/config.go` `ValidFrontchannelLogoutURI`, `internal/server/frontchannel.go`.
  - I36 `tls_client_auth` verifies the chain against `tls.client_ca` only, then the subject; the self-signed method
    compares with the client's `x5c`. Enforced: `internal/server/mtls.go` `authenticateCertificate`, `certBinding`.
  - I37 A FAPI client's rules (pushed requests, `code`, PKCE S256, bound tokens) hold for it; provider paths refuse
    it. Enforced: `internal/server/fapi.go` `fapiBinding`, `internal/server/oidc.go` `validateAuthorization`.
  - I38 `jwks_uri` and `request_uri` are fetched only when registered (no redirects, 64 KiB, status 200). Enforced:
    `internal/server/jwksuri.go`, `internal/server/requestobject.go` `fetchRequestObject`.
  - I39 An ID token hint verifies with the published keys, and with a client secret only for the HS256 client it is
    addressed to. Enforced: `internal/server/idtokenhint.go` `verifyIDTokenHint`.
- sinks: token signing, redirects to client URIs, form_post and web_message pages, outbound requests.

### S3 SAML IdP endpoints
- paths: `internal/server/samlidp.go`, `internal/server/saml_message.go`, `internal/server/slo.go`, `internal/server/slo_soap.go`, `internal/server/soapclient.go`, `internal/saml/**`
- reached by: P1, P2
- input: AuthnRequests and Logout messages (Redirect, POST, SOAP), signatures, `RelayState`, `EncryptedID`.
- invariants:
  - I17 XML is parsed without DTDs, nested at most 128 deep, at most 256 KiB per message, and canonicalized in time
    linear in its size. Enforced: `internal/saml/verify.go` `parseTree` and canonicalization, `MaxMessage`.
  - I18 The only accepted signature is a direct child of the verified root, references the root's unique ID, and is
    checked with the SP's configured certificate, never `KeyInfo`; the application reads the verified node.
    Enforced: `internal/saml/verify.go` `verifyEnveloped`.
  - I19 Redirect-binding signatures match percent-decoded parameters and refuse repeated parameters. Enforced:
    `internal/saml/idp.go` `VerifyRedirectSignature`.
  - I19a `/saml/slo/soap` refuses every unsigned LogoutRequest and every one from an SP without a certificate.
    Enforced: `internal/server/slo_soap.go`.
  - I20 `EncryptedID` decryption uses allow-listed algorithms and fails with one error after the signature checks.
    Enforced: `internal/saml/decrypt.go`.
  - I21 Responses go only to the SP's registered ACS / SLO URLs; outbound SOAP goes only to the stored
    `slo_soap_url`, with a timeout, no redirects and a size cap. Enforced: `internal/server/samlidp.go`,
    `internal/server/soapclient.go`, `internal/server/slo.go` `checkLogoutAnswer`, `relayStateOK`.
- sinks: assertion signing and encryption, POST forms to SP URLs, session termination.

### S4 Token formats and keys
- paths: `internal/jose/**`, `internal/server/keys.go`, `internal/server/algkeys.go`, `internal/server/keyrotation.go`
- reached by: P1, P2
- input: JWTs presented as access tokens, ID token hints, logout tokens, subject tokens, JWEs.
- invariants:
  - I22 JWT verification is key-led (the key named by `kid` decides the algorithm); `none` and HMAC are never
    accepted. Enforced: `internal/jose/keyset.go` `Verify`.
  - I23 The key set publishes public keys only. Enforced: `internal/jose/keyset.go` `JWKS`.
- sinks: signing with A1.

### S5 Emulation profiles
- paths: `internal/server/profile*.go`, `internal/server/entra_refresh.go`, `internal/server/firebase_*.go`, `internal/server/apple_first.go`, `internal/server/keycloak_logout.go`, `internal/server/errorform.go`, `internal/server/devicestyle.go`, `internal/server/accounts.go`, `internal/server/uuid.go`, `internal/config/profile.go`, `internal/config/auth0.go`, `internal/config/google.go`
- reached by: P1, P2, P3
- input: provider-shaped requests at the profile's routes (tenant and realm paths, Identity Toolkit bodies).
- invariants:
  - I24 Profile hooks change only provider-specific claims and paths; the `claims` hook does not set `iss`, `exp`,
    `aud`, `nonce`, `sid` or the hashes. Enforced: `internal/server/profile.go` (`TestProfileClaimsKeepFaultClaims`).
  - I25 The Firebase toolkit sign-in applies the same password, disabled-user and second-factor rules as the web
    sign-in (stated). Enforced: `internal/server/firebase_toolkit.go`.
  - I40 A provider behaviour applies only at the profile's surface; IdPify's own root paths keep their checks.
    Enforced: `internal/server/profile.go` `onProviderSurface`, `refuseProviderGrant`.
- sinks: token issuance through `buildTokens`, refresh grants.

### S6 Admin UI
- paths: `internal/server/admin.go`, `internal/server/*_admin.go`, `internal/server/webui.go`, `internal/server/seed.go`
- reached by: P3, P6
- input: forms and uploads (users, clients, SPs, targets, sessions, keys, outages, snapshots, bulk users).
- invariants:
  - I26 Every `/admin` route requires a signed-in user with `Admin` and, for POST, a valid CSRF token. Enforced:
    `internal/server/server.go` `requireAdmin`.
  - I27 The config-file admin is re-applied on every start and cannot be deleted or have its password changed in the
    UI. Enforced: `internal/server/seed.go`.
- sinks: store writes, key rotation, outbound SCIM runs.

### S7 Test API, state documents and dynamic registration
- paths: `internal/server/test*.go`, `internal/server/scim_testapi.go`, `internal/server/events.go`, `internal/server/outage.go`, `internal/server/ratelimit.go`, `internal/server/export.go`, `internal/server/snapshot.go`, `internal/server/bulk.go`, `internal/server/openapi.go`, `internal/server/register.go`, `internal/config/seeds.go`, `internal/config/marshal*.go`
- reached by: P1, P2, P5, P6
- input: the API key, JSON and CSV bodies, uploaded configuration documents, registration tokens and metadata.
- invariants:
  - I28 `/test/*` routes exist only with `test_mode.api_key` (at least 16 characters) and compare the bearer key in
    constant time; only the OpenAPI description and the sign-in link are keyless. Enforced:
    `internal/server/testapi.go` `testAPIRoutes`, `requireAPIKey`; `internal/config/config.go`.
  - I29 Registration routes exist only with `registration.enabled`; read, update and delete need the client's
    registration access token. Enforced: `internal/server/register.go` `registrationRoutes`, `requireRegistration`.
  - I41 A browser sign-in link works once, within 60 seconds, for a user that is still enabled. Enforced:
    `internal/server/testsignin.go` `handleTestSignIn`.
  - I42 Snapshot uploads and imports are parsed without the environment, checked against this server's settings and
    applied all or nothing. Enforced: `config.ParseSnapshot`, `config.CheckUserSeeds`, `snapshotPlan`, `bulkCreate`.
  - I43 An export without credentials writes every secret as `${NAME}` and escapes `${` in values. Enforced:
    `internal/server/export.go` `exportSecretPaths` (`TestExportSecretFieldsKnown`), `internal/config` `Marshal`.
- sinks: store writes, token minting, session creation.

### S8 Outbound clients and provisioning
- paths: `internal/server/scim*.go`, `internal/server/backchannel.go`, `internal/server/soapclient.go`, `internal/server/ciba.go`, `internal/server/jwksuri.go`, `internal/server/trace.go`
- reached by: P2, P4, P6
- input: answers of SCIM, logout, ping, SOAP and key-set endpoints at configured or registered URLs.
- invariants:
  - I30 Outbound requests use a client with a timeout and no redirects, and cap the size of answers. Enforced:
    `internal/server/backchannel.go` `outboundClient`, `internal/server/soapclient.go`, `internal/server/scim.go`.
  - I31 SCIM requests go only below the stored `base_url` with path-escaped IDs; the bearer token is never logged or
    shown. Enforced: `internal/server/scim.go`.
- sinks: HTTP requests from the IdP host.

### S9 Configuration, storage and startup
- paths: `main.go`, `internal/config/**`, `internal/store/**`
- reached by: P7
- input: config file or `IDPIFY_CONFIG`, environment variables, `state.json`, `sessions.json`.
- invariants:
  - I32 Unknown config fields are refused; `${NAME}` is substituted after parsing, never in raw text; errors name the
    source, never the content. Enforced: `internal/config/config.go`, `internal/config/env.go`, `main.go` `loadConfig`.
  - I33 Store changes are all-or-nothing and passwords are hashed with PBKDF2-SHA256 (1000 to 10,000,000
    iterations, default 210,000). Enforced: `internal/store/store.go` `commitLocked`, `internal/config/hashing.go`.
- sinks: files in the data directory (keys, state, sessions).

### S10 Build and release pipeline
- paths: `.github/workflows/**`, `tools/release/**`, `Dockerfile`
- reached by: P7
- input: tags, pull requests.
- invariants:
  - I34 Workflows use only `actions/*` pinned by commit, top-level `permissions: contents: read`, write access only
    in the release jobs after CI, never `pull_request_target`. Enforced: `workflowcheck_test.go`.
- sinks: published release archives and container images.

## Global invariants
- G1 Request bodies are capped at 1 MiB, except snapshot uploads and user imports at 8 MiB. Enforced:
  `internal/server/server.go` `middleware`, `internal/server/snapshot.go` `largeUpload`.
- G2 Every place that ends a session on purpose calls `notifyLogout`; an ended session, grant or disabled user is not
  accepted again. Enforced: `internal/server/backchannel.go` `notifyLogout`, `server.go` `currentSession`.
- G3 The binary has no third-party Go dependencies. Enforced: `repo_test.go`.
- G4 Logs never carry a secret, password, code, token, assertion or query string. Enforced: `TestLogNoSecrets`.
