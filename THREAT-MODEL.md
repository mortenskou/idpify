# Threat model: IdPify
<!-- threat-model-format: 1 -->

Written from `SECURITY.md`, `CLAUDE.md`, `README.md`, `docs/` and the code, and confirmed by the owner.

## System
A test identity provider (OIDC/OAuth 2.0 server, SAML 2.0 IdP) for end-to-end tests, CI and development: one Go
binary or container image, configured by one JSON file or `IDPIFY_CONFIG`, state in one JSON file or in memory. It
runs next to the apps under test, also in shared test environments (stated); never on the internet or with real
accounts (`SECURITY.md`). Tests, `testdata/`, `examples/`, `tools/`, `openspec/` and the `design-system/` reference
files do not ship; `.github/workflows` builds and publishes the releases.

## Principals
- P1 Network peer without credentials: any party that can reach the listener (a test network, a CI runner, or a
  browser page on another site that makes the user's browser send requests). Controls: every request to the public
  endpoints (`/authorize`, `/token`, `/par`, `/userinfo`, `/introspect`, `/revoke`, `/saml/*`, `/login*`, `/device`,
  `/bc-authorize`, `/register` when open, profile routes), cross-site navigations and form posts. Trusted for: nothing.
- P2 Relying party / service provider (OIDC client or SAML SP): holds a client secret, a private key, or a registered
  SP certificate. Controls: authorization and token request parameters, request objects, client assertions, DPoP
  proofs, AuthnRequests, LogoutRequests/Responses, SOAP messages, and (with registration) its own metadata including
  redirect, logout, back-channel and ping URLs. Trusted for: tokens and assertions for itself and the users that
  sign in to it; not for another client's tokens, codes, grants or sessions.
- P3 End user: a non-admin account. Controls: credentials, TOTP codes, passkeys, consent answers, account-page
  actions, device and CIBA approvals. Trusted for: their own account and sessions only.
- P4 SCIM server and other outbound peers (apps' SCIM servers, back-channel logout, CIBA ping and SOAP SLO
  endpoints). Controls: the responses to IdPify's outbound requests. Trusted for: nothing beyond their answer.
- P5 Test harness with `test_mode.api_key`: may reset state, mint tokens, rotate keys, manage users and approve CIBA
  requests through `/test/*`. Trusted for: everything the test API offers, when configured.
- P6 Admin user (web UI): trusted for every configuration change in the UI.
- P7 Operator: writes `config.json` / `IDPIFY_CONFIG`, environment variables and the data directory; chooses the
  listener, TLS, `trust_proxy`, profile, test switches and faults. Fully trusted.

Deployment facts: single tenant, one emulation profile per server; reachable only from a private test network or
localhost (stated); over https, usually with the self-signed certificate (stated; plain http is possible but
not the intended setup); no reverse proxy unless `trust_proxy` is set; test switches,
registration, device flow, CIBA and persisted sessions are off unless configured.

## Assets
- A1 Token-signing keys and SAML signing/encryption key (RS256, PS256, ES256 private keys in the data directory).
- A2 Session cookies, CSRF tokens, flow state, authorization and device codes, CIBA `auth_req_id`s, refresh tokens,
  opaque access tokens, pushed request URIs.
- A3 User credentials and factors: password hashes, TOTP secrets, passkey credentials, consent records.
- A4 Client secrets, registration access tokens, `test_mode.api_key`, SCIM bearer tokens.
- A5 Issued ID/access tokens and SAML assertions: whoever forges or steals one signs in to an app as a user.
- A6 Integrity of the store (`state.json`) and the admin flag of accounts.
- A7 The network position of the IdP host: outbound requests it can be made to send.

## Wanted
- W1 A token, code, assertion or session issued to or for one client/SP/user that another client, SP or
  user can obtain or redeem (code injection, redirect or `RelayState` manipulation, missing client binding, PKCE or
  DPoP bypass, wrong audience accepted). Where: S2, S3, S5.
- W2 A way around a signature, certificate or XML parsing check (signature wrapping, XXE, DTDs, key taken from the
  message, algorithm confusion, `none`/HMAC accepted). Where: S3, S4. Why: stated in `SECURITY.md`.
- W3 CSRF, open redirect, cross-site scripting, clickjacking or path traversal on the web UI and the protocol
  endpoints. Where: S1, S2, S3, S6. Why: stated in `SECURITY.md`.
- W4 A test switch (test API, password grant, `magic_otp`, `show_totp_codes`, fault injection) that works while it
  is turned off, or a fault that applies to a client that did not choose it. Where: S2, S7. Why: `SECURITY.md`.
- W5 Secrets or tokens leaking into logs, error messages, pages or responses where they do not belong. Where: all.
- W6 Sign-in bypass: a second factor, step-up, consent, enrollment gate, disabled user or ended
  session/grant that is skipped or still accepted. Where: S1, S2, S5.
- W7 A non-admin user or an unauthenticated peer changing configuration, users or keys, or a client making
  IdPify send requests to addresses that only the IdP host can reach. Where: S6, S7, S8.

## Not wanted
- N1 The test API and the test-mode password grant issuing tokens without a sign-in page once configured.
  Reason: feature for testing. Source: `SECURITY.md`.
- N2 Fault injection producing expired, unsigned or otherwise broken tokens and responses for the client or SP that
  has the fault set. Reason: feature. Source: `SECURITY.md`.
- N3 `test_mode.magic_otp` and `test_mode.show_totp_codes` when set. Reason: feature. Source: `SECURITY.md`.
- N4 The self-signed TLS certificate and the example passwords in `config.example.json`. Reason: accepted.
  Source: `SECURITY.md`.
- N5 No rate limiting and no account lockout (password guessing, TOTP guessing, request floods). Reason: accepted;
  an optional, realistic rate limit is planned. Source: `SECURITY.md`, `README.md`.
- N6 Problems that need IdPify reachable from the internet or holding real accounts. Reason: out of the deployment
  model. Source: `SECURITY.md`.
- N7 Actions of the admin user (P6), the test-API holder (P5) or the operator (P7) within their documented powers,
  including admin actions on users without step-up. Reason: trusted principals. Source: `CLAUDE.md` ("Admin actions
  on users are not gated"), `SECURITY.md`.
- N8 Dynamic client registration without `initial_access_token` letting anyone create clients. Reason: documented
  and warned at start. Source: `internal/server/register.go` `registrationRoutes`, `docs/`.
- N9 Documented limitations (`docs/limitations.md`), unless they break an invariant below. Source: the docs.

## Validation
- V1 A finding names the request, the principal (P1-P4) that sends it, the configuration it needs (which switches,
  profile and client settings), and the handler path to the operation, with file and line.
- V2 A finding that needs a test switch or fault must show it working while that switch is off, or for a client or SP
  that did not choose it; otherwise N1-N3 apply.
- V3 A denial of service counts only when one unauthenticated request or a small number of them (P1) causes CPU,
  memory or disk use far above the request size despite the documented limits (`MaxBytesReader` 1 MiB,
  `saml.MaxMessage`, `maxDepth`); request floods are N5 (stated).
- V4 Crypto/format findings are checked against an independent implementation (`tools/crosscheck/run.sh`, the
  generators in `internal/saml/testdata/` and `internal/jose/testdata/`); behaviour with the e2e tests (`go test ./...`).

## Surfaces
### S1 Sign-in pipeline, sessions and account self-service
- paths: `internal/server/login.go`, `internal/server/account.go`, `internal/server/server.go`, `internal/server/persist.go`, `internal/server/revoke_sessions.go`, `internal/totp/**`, `internal/webauthn/**`, `internal/cbor/**`, `internal/qr/**`, `internal/server/web/**`
- reached by: P1, P3
- input: credentials, TOTP codes, WebAuthn client data, authenticator data and CBOR attestation, flow IDs, return
  paths, cookies, CSRF tokens.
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
  - I7a A sign-in attempt belongs to one account: the password and passkey steps refuse an attempt bound to another
    account, inside the attempt's locked update; a step-up attempt ends with the session it started from; cancelling
    is `POST /login/cancel` with the attempt's ID and cookie. Enforced: `internal/server/login.go`
    `handleLoginPassword`, `stepUpLive`, `flowForPost`.
- sinks: session creation, store writes of factors, HTML templates.

### S2 OIDC/OAuth 2.0 endpoints
- paths: `internal/server/oidc.go`, `internal/server/clientauth.go`, `internal/server/requestobject.go`, `internal/server/par.go`, `internal/server/consent.go`, `internal/server/device.go`, `internal/server/ciba.go`, `internal/server/poll.go`, `internal/server/dpop.go`, `internal/server/cors.go`, `internal/server/exchange.go`, `internal/server/opaque.go`, `internal/server/jsonform.go`, `internal/server/register.go`, `internal/server/backchannel.go`, `internal/server/frontchannel.go`
- reached by: P1, P2, P3
- input: authorization request parameters, request objects, pushed requests, token request forms and JSON bodies,
  client credentials and assertions, DPoP proofs, bearer tokens, `Origin` headers, registration metadata.
- invariants:
  - I8 Every authorization request (from `/authorize`, `/par` or a request object) passes the same checks before it
    is stored, and redirect URIs are compared exactly with the registered ones. Enforced: `internal/server/oidc.go`
    `validateAuthorization`.
  - I9 Every client-authenticating endpoint goes through one function; public clients send no secret; secrets are
    compared in constant time; assertion `jti`s are recorded only after they verify. Enforced:
    `internal/server/clientauth.go` `authenticateClient`, `authenticateAssertion`.
  - I10 Client JWTs are verified only with that client's configured keys; `none`, HMAC, `crit` and header keys
    (`jwk`, `jku`, `x5c`, `x5u`) are refused; nothing is fetched. Client and DPoP RSA keys are 2048
    to 8192 bits (`jose.MaxRSABits`). Enforced: `internal/jose/clientkeys.go` `VerifyClientJWT`.
  - I11 Codes, device codes, CIBA requests, refresh tokens and pushed request URIs are single-use and bound to the
    client that got them; PKCE and DPoP bindings are checked after the code is taken. Enforced:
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
  - I15b Token grants hold `Server.issuing` for reading across the grant switch and every revocation of refresh or
    opaque tokens holds it for writing, so a revocation sees every token issued before it. The lock is not
    reentrant: no revocation may be called from inside the grant switch. Enforced: `internal/server/oidc.go`
    `handleToken`.
  - I15c Profile hooks never change `auth_time`, which marks a user's access token for introspection and token
    exchange. Enforced: `TestProfileClaimsKeepFaultClaims`, `TestProfileFaultsKeepAuthTime`.
  - I16 Front-channel logout URIs are plain hosts only, checked again when frames are built. Enforced:
    `internal/config/config.go` `ValidFrontchannelLogoutURI`, `internal/server/frontchannel.go`.
- sinks: token signing, redirects to client URIs, form_post and web_message pages, outbound back-channel and ping
  requests.

### S3 SAML IdP endpoints
- paths: `internal/server/samlidp.go`, `internal/server/slo.go`, `internal/server/slo_soap.go`, `internal/server/soapclient.go`, `internal/saml/**`
- reached by: P1, P2
- input: AuthnRequests and Logout messages over Redirect, POST and SOAP; query-string signatures; `RelayState`;
  `EncryptedID`.
- invariants:
  - I17 XML is parsed without DTDs, nested at most 128 deep, at most 256 KiB per message, and canonicalized in time
    linear in its size without a limit on namespace declarations (only the apex looks at the declarations in
    scope). Enforced: `internal/saml/verify.go` `parseTree` and canonicalization, `internal/saml` `MaxMessage`.
  - I18 The only accepted signature is a direct child of the verified root, references the root's unique ID, and is
    checked with the SP's configured certificate, never `KeyInfo`; the application reads the verified node.
    Enforced: `internal/saml/verify.go` `verifyEnveloped`.
  - I19 Redirect-binding signatures match percent-decoded parameters and refuse repeated parameters. Enforced:
    `internal/saml/idp.go` `VerifyRedirectSignature`.
  - I19a `/saml/slo/soap` refuses every unsigned LogoutRequest and every LogoutRequest from an SP without a
    certificate, whatever `require_signed_requests` says (SAML 2.0 Profiles 4.4.3.1). Enforced:
    `internal/server/slo_soap.go`.
  - I20 `EncryptedID` decryption uses allow-listed algorithms and fails with one error after the signature checks.
    Enforced: `internal/saml/decrypt.go`.
  - I21 Responses go only to the SP's registered ACS / SLO URLs; outbound SOAP goes only to the stored
    `slo_soap_url`, with a timeout, no redirects and a size cap. Enforced: `internal/server/samlidp.go`,
    `internal/server/soapclient.go`, `internal/server/slo.go` `checkLogoutAnswer`, `relayStateOK`.
- sinks: assertion signing and encryption, POST forms to SP URLs, session termination.

### S4 Token formats and keys
- paths: `internal/jose/**`, `internal/server/keys.go`, `internal/server/algkeys.go`, `internal/server/keyrotation.go`
- reached by: P1, P2
- input: JWTs presented as access tokens, ID token hints, logout tokens, subject tokens.
- invariants:
  - I22 JWT verification is key-led: the published key named by `kid` decides the algorithm; `none` and HMAC are
    never accepted. Enforced: `internal/jose/keyset.go` `Verify`.
  - I23 The key set publishes public keys only. Enforced: `internal/jose/keyset.go` `JWKS`.
- sinks: signing with A1.

### S5 Emulation profiles
- paths: `internal/server/profile*.go`, `internal/server/entra_refresh.go`, `internal/server/firebase_toolkit.go`, `internal/server/uuid.go`, `internal/config/profile.go`, `internal/config/auth0.go`, `internal/config/google.go`
- reached by: P1, P2, P3
- input: provider-shaped requests at the profile's routes (tenant paths, `/oauth/*`, Identity Toolkit JSON bodies).
- invariants:
  - I24 Profile hooks change only provider-specific claims and paths; the `claims` hook does not set `iss`, `exp`,
    `aud`, `nonce`, `sid` or the hashes. Enforced: `internal/server/profile.go` (tested by
    `TestProfileClaimsKeepFaultClaims`).
  - I25 The Firebase toolkit sign-in applies the same password, disabled-user and second-factor rules as the web
    sign-in (stated). Enforced: `internal/server/firebase_toolkit.go`.
- sinks: token issuance through `buildTokens`, refresh grants.

### S6 Admin UI
- paths: `internal/server/admin.go`, `internal/server/scim_admin.go`, `internal/server/webui.go`, `internal/server/seed.go`
- reached by: P3, P6
- input: forms for users, clients, SPs, provisioning targets, sessions and keys.
- invariants:
  - I26 Every `/admin` route requires a signed-in user with `Admin` and, for POST, a valid CSRF token. Enforced:
    `internal/server/server.go` `requireAdmin`.
  - I27 The config-file admin is re-applied on every start and cannot be deleted or have its password changed in the
    UI. Enforced: `internal/server/seed.go`.
- sinks: store writes, key rotation, outbound SCIM runs.

### S7 Test API and dynamic registration
- paths: `internal/server/testapi.go`, `internal/server/scim_testapi.go`, `internal/server/register.go`
- reached by: P1, P2, P5
- input: bearer API key, JSON bodies, registration access tokens and client metadata.
- invariants:
  - I28 `/test/*` routes exist only with `test_mode.api_key` (at least 16 characters) and compare the bearer key in
    constant time. Enforced: `internal/server/testapi.go` `testAPIRoutes`, `requireAPIKey`;
    `internal/config/config.go`.
  - I29 Registration routes exist only with `registration.enabled`; read, update and delete need the client's
    registration access token. Enforced: `internal/server/register.go` `registrationRoutes`, `requireRegistration`.
- sinks: store writes, token minting.

### S8 Outbound clients and provisioning
- paths: `internal/server/scim.go`, `internal/server/backchannel.go`, `internal/server/soapclient.go`, `internal/server/ciba.go`
- reached by: P2, P4, P6
- input: responses of SCIM, back-channel, ping and SOAP endpoints; the URLs come from configuration, the admin UI or
  registration.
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
  - I33 Store changes are all-or-nothing and passwords are hashed with PBKDF2-SHA256. Enforced:
    `internal/store/store.go` `commitLocked`.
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
- G1 Request bodies are capped at 1 MiB. Enforced: `internal/server/server.go` `middleware`.
- G2 Every place that ends a session on purpose calls `notifyLogout`; an ended session, grant or disabled user is not
  accepted again. Enforced: `internal/server/backchannel.go` `notifyLogout`, `server.go` `currentSession`.
- G3 The binary has no third-party Go dependencies. Enforced: `repo_test.go`.
