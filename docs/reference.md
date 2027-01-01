# Features, endpoints and standards

Everything IdPify does at a glance, its endpoints, and the specifications it implements.

- [Features](#features)
- [Endpoints](#endpoints)
- [Standards](#standards)

## Features

**Login pipeline**
- Password login with PBKDF2-SHA256 hashing
- TOTP (RFC 6238), compatible with any authenticator app, enrolled by scanning a QR code (generated server-side by a built-in encoder)
- Passkeys (WebAuthn L2): ES256, RS256, Ed25519, discoverable credentials, sign-counter clone detection
- MFA policy per client or SP: `optional`, `required` or `none`. Users can also be marked "MFA required". A request waiting for sign-in follows the policy as it is when it is answered: set to `required` meanwhile, the request asks for a second factor.
- Forced enrollment: if MFA is required and the user has no second factor, they set one up during login; a user who already has one must use it, and the enrollment pages refuse to add another. After a passkey that does not verify the user, the second step asks for the user's password, so such a sign-in reaches enrollment only for a user without a password
- Step-up: an existing single-factor session is asked for a second factor when an app requires it, and before the user changes, adds or removes an authenticator app or passkey, or signs out everywhere, while they already have one (as Entra's security info and Okta's account management policy ask for MFA). The first second factor is set up without it.
- Account page: profile, password, authenticator app, passkeys, the apps the user allowed, and their sessions with **Sign out everywhere**, which ends every session of the user (this browser's too), revokes their refresh tokens and notifies their apps, as Entra's "Sign out everywhere" does
- A passkey with user verification counts as MFA on its own

**OpenID Connect / OAuth 2.0**
- Discovery, JWKS, authorization code flow with PKCE (S256/plain), `response_mode=form_post` and `fragment`
- [Implicit and hybrid flows](oidc.md#implicit-and-hybrid-flows) (deprecated) for older apps, per client and off by default
- Grants: `authorization_code`, `refresh_token` (rotating), `client_credentials`
- [Refresh tokens only with `offline_access`](oidc.md#refresh-tokens), as in Entra ID, Okta and Auth0
- [Key-based clients](oidc.md#key-based-clients): `private_key_jwt` and [`client_secret_jwt`](oidc.md#secret-signed-assertions) client authentication (RFC 7523) and [signed request objects](oidc.md#signed-request-objects) (JAR, RFC 9101; by value, or [by reference](oidc.md#request-objects-by-reference) from registered URLs) with RSA, EC (P-256, P-384) or Ed25519 keys registered per client
- [Pushed authorization requests](oidc.md#pushed-authorization-requests) (PAR, RFC 9126): the request goes to `/par` over the back-channel and the browser brings only a one-time `request_uri`
- [Signed authorization responses](oidc.md#signed-authorization-responses-jarm) (JARM): `response_mode` `query.jwt`, `fragment.jwt`, `form_post.jwt` and `jwt`, signed per client, with faults
- [Encrypted ID tokens and signed userinfo](oidc.md#encrypted-id-tokens-and-signed-userinfo): ID tokens as nested JWEs (RSA-OAEP, RSA-OAEP-256; AES-CBC-HMAC and AES-GCM) to the client's key, userinfo as a signed JWT, per client, with faults
- [Device flow](oidc.md#device-flow) (RFC 8628) for command-line tools and devices, when enabled
- [CIBA](oidc.md#ciba) (Client-Initiated Backchannel Authentication) in poll and ping mode, approved on the user's account page or through the test API, when enabled
- [DPoP](oidc.md#dpop) (RFC 9449): access tokens, and public clients' refresh tokens, bound to a key the client holds, at every grant and at userinfo, with optional server nonces
- [FAPI 2.0](oidc.md#fapi-20) per client: the Security Profile (pushed requests with PKCE, key- or certificate-based client authentication, sender-constrained tokens, refresh tokens not rotated) and Message Signing (signed pushed requests and JARM responses)
- [Mutual TLS](oidc.md#mutual-tls) (RFC 8705): `tls_client_auth` and `self_signed_tls_client_auth` client authentication, and access tokens (and public clients' refresh tokens) bound to the client's certificate
- [APIs and token exchange](oidc.md#apis-and-token-exchange): access tokens for another client acting as an API (`api://…` scopes, `.default`, `resource` indicators), and RFC 8693 token exchange (with actor tokens) and Entra's on-behalf-of for clients that are allowed
- `userinfo`, `introspect`, `revoke`, RP-initiated logout (`end_session_endpoint`)
- [CORS](oidc.md#browser-apps-cors) for single-page apps on another origin: the token endpoint, userinfo, revocation, introspection, PAR, device authorization, discovery and the key set, checked per client
- [Back-channel logout](oidc.md#back-channel-logout): signed logout tokens POSTed to apps when a session ends
- [Front-channel logout](oidc.md#front-channel-logout): apps' logout pages loaded in hidden frames on the signed-out page, with `iss` and `sid`
- Dynamic client registration and management (RFC 7591/7592), when enabled, with [software statements](oidc.md#software-statements) from trusted issuers
- Consent page per client with a choice per scope, remembered per scope, with `prompt=consent`, `consent_required` and withdrawal on the account page
- `prompt=none|login`, `max_age`, `acr_values=mfa`, `nonce`, the `iss` response parameter (RFC 9207)
- The [`claims` request parameter](oidc.md#claims-parameter): single claims for the ID token or userinfo, an essential `acr`, a requested `sub`
- ID tokens signed with RS256, or per client [PS256, ES256, RS384, RS512, ES384, EdDSA](signing-keys.md#signing-algorithms) or [HS256](signing-keys.md#hs256-id-tokens), with `amr` (`pwd`, `otp`, `hwk`, `user`, `mfa`), `acr` (`1fa`/`mfa`), `auth_time`, `sid`, `at_hash`, `c_hash`, groups and custom claims
- Access tokens are RFC 9068-style JWTs (`typ: at+jwt`; under the Auth0 profile `typ: JWT` by default, as Auth0's)

**SAML 2.0 IdP**
- Metadata, SP-initiated SSO (HTTP-Redirect and HTTP-POST bindings), IdP-initiated SSO
- The Assertion is always signed (RSA-SHA256, exclusive C14N); signing the Response is optional
- Signed SP messages (AuthnRequest, LogoutRequest, LogoutResponse) are verified on both bindings against the SP's configured certificate:
  - HTTP-Redirect: query-string signatures
  - HTTP-POST: enveloped XML signatures, with a built-in Canonical XML 1.0 / Exclusive C14N implementation (with or without comments, `InclusiveNamespaces`)
  - Algorithms: RSA-SHA1/256/512 and ECDSA-SHA256/384/512
  - Signature-wrapping defenses: the only accepted signature is a direct child of the message root, referencing the root's ID; the ID must be unique; the key comes from the SP's configured certificate, never from `KeyInfo`.
  - "Require signed requests" rejects unsigned AuthnRequests and LogoutRequests, and does not count an unsigned LogoutResponse as a confirmed logout.
- `ForceAuthn`, `IsPassive` (returns `NoPassive`), and `RequestedAuthnContext` asking for MFA (REFEDS MFA, `*MultiFactor*`, `*TwoFactor*`)
- NameID formats: email, persistent, transient, unspecified
- Attributes sent: `username`, `uid`, `email`, `name`, `groups`, `amr`, plus the user's custom claims
- **Encrypted assertions** (XML Encryption): AES-256/128-GCM or AES-256/128-CBC data encryption, with RSA-OAEP key transport (`rsa-oaep-mgf1p` or `xmlenc11#rsa-oaep`). The assertion is signed first, then encrypted.
- [Encrypted NameIDs and attributes](saml.md#encrypted-nameids-and-attributes): `EncryptedID` and `EncryptedAttribute`, alone or inside an encrypted assertion, and encrypted NameIDs in Single Logout in both directions
- **Single Logout** (front-channel, HTTP-Redirect and HTTP-POST, and [SOAP](saml.md#soap-single-logout) in both directions):
  - SP-initiated: the IdP logs the user out of every other SP in the session, then answers the initiating SP with a signed LogoutResponse. If an SP doesn't confirm, the status is `PartialLogout`.
  - IdP-initiated: signing out at the IdP (including the OIDC `end_session_endpoint`) logs the user out of each SAML SP in turn.
  - Sessions are found by `SessionIndex`, so cross-site POSTs without cookies still work. SPs without an SLO URL are skipped.
  - SPs with a SOAP logout URL are told server to server instead of through the browser, also when an administrator revokes the session. SPs can end sessions at `POST /saml/slo/soap` without a browser.
- Limits on what an SP sends: messages of at most 256 KiB (decoded) on every binding, SOAP included, elements nested at most 128 levels deep, request IDs of at most 256 bytes, and a `RelayState` of at most 8192 bytes. Anything more gets 400 (a SOAP Fault on `/saml/slo/soap`). Within these limits, checking a signature takes time and memory in proportion to the message, however many namespace declarations or `InclusiveNamespaces` prefixes it has. A `RelayState` longer than the 80 bytes the SAML bindings specification allows is accepted and returned unchanged, as Shibboleth (OpenSAML) and other identity providers do, and noted in the log.
- Import SPs by pasting their metadata XML in the admin UI. This picks up ACS and SLO endpoints (a SOAP one when it is the SP's only logout endpoint), and the signing and encryption certificates.

**Provisioning**
- [SCIM 2.0 provisioning](provisioning.md) to your app, as Entra ID does it, but before the change returns: users, groups, scope groups, disable or delete, Entra's PATCH quirks, and a log of every request

**Testing aids**
- [Fault injection](../README.md#security-testing-in-ci) per client or SP: broken tokens, assertions, logout tokens, front-channel logout frames and CIBA pings, so you can test that your app rejects them
- [Emulation profiles](profiles.md) for Entra ID, Cognito, Okta, Auth0, Google Sign-In, Firebase Authentication and Keycloak
- A [test API](test-api.md): reset, tokens without a browser, key rotation, CIBA answers, users and provisioning
- [Reproducible setups](ci.md): fixed user IDs, signing keys and TOTP seeds, secrets from environment variables, in-memory state
- [Sessions across restarts](configuration.md#sessions-across-restarts), to test an app against an IdP that restarts

**Admin UI**
- Users: profile, groups, custom claims, password reset, MFA requirement, fixed TOTP seed, passkey removal, MFA reset, disable/delete, and **Revoke all sessions** (every session ends and every refresh token is revoked for good, as Entra's "Revoke sessions" does)
- OIDC clients: redirect URIs, allowed origins, back-channel and front-channel logout URIs, API scopes, token exchange, public/confidential, secret rotation, MFA policy, faults, and a "try it" authorize link
- SAML SPs: ACS URLs, NameID format, signing options, Single Logout endpoints (front-channel and SOAP), encryption of assertions, NameIDs and attributes, request-signature requirement, faults, IdP-initiated login
- [Provisioning](provisioning.md) targets: SCIM base URL, token, scope, groups, deprovisioning, PATCH style, faults, Provision now, on-demand provisioning and the request log
- Active sessions, with revoke

**Look and feel**
- Every page is built from the design system in [`design-system/`](../design-system/README.md): sidebar navigation, tables, cards, and a confirmation dialog before anything is deleted, removed, revoked, reset or rotated.
- Light and dark themes. The page follows your operating system's setting; the button in the top bar switches and remembers your choice.
- Nothing is loaded from another host, so it works offline. The design system's web font (Inter) is therefore not loaded and the UI uses your system font.

## Endpoints

The root endpoints. [Emulation profiles](profiles.md) add their provider's paths next to them.

| Path | What |
|---|---|
| `/.well-known/openid-configuration` | OIDC discovery |
| `/authorize`, `/token`, `/userinfo`, `/jwks` | OIDC / OAuth 2.0 |
| `/.well-known/oauth-authorization-server` | The same document, under the OAuth 2.0 metadata name |
| `/introspect`, `/revoke`, `/logout` | Token management, end session |
| `/par` | [Pushed authorization requests](oidc.md#pushed-authorization-requests) |
| `/register`, `/register/{client_id}` | [Dynamic client registration](oidc.md#dynamic-client-registration), with `registration.enabled` |
| `/device_authorization`, `/device` | [Device flow](oidc.md#device-flow), with `device_flow.enabled` |
| `/bc-authorize`, `/account/sign-in-requests` | [CIBA](oidc.md#ciba), with `ciba.enabled` |
| `/saml/metadata`, `/saml/sso`, `/saml/slo`, `/saml/idp-init?sp=…` | [SAML 2.0](saml.md) |
| `/saml/slo/soap` | [SOAP Single Logout](saml.md#soap-single-logout), `POST` only |
| `/test/reset`, `/test/token`, `/test/keys/rotate`, `/test/keys/retire`, `/test/ciba`, `/test/ciba/approve`, `/test/ciba/deny` | [Test API](test-api.md), only with `test_mode.api_key` |
| `/test/users`, `/test/provisioning/{target}/…` | [Provisioning](provisioning.md) through the test API, only with `test_mode.api_key` |
| `/test/users/{username}/revoke-sessions` | [Revoking all of a user's sessions](test-api.md) through the test API, only with `test_mode.api_key` |
| `/login`, `/account`, `/admin` | Web UI (a sign-in is cancelled with the page's **Cancel** button, a `POST /login/cancel` with the sign-in attempt's identifier; a plain link to it does nothing) |
| `/healthz` | Health check, answers `ok` |

## Standards

IdPify implements these specifications, or the parts listed. It is not certified against any of them; the limits are under [Known limitations](limitations.md) and in each feature's section.

**IETF RFCs**

- [RFC 6749](https://rfc.dk/rfc6749): OAuth 2.0: authorization code, client credentials and refresh token grants, the implicit grant
- [RFC 6750](https://rfc.dk/rfc6750): Bearer tokens at the userinfo endpoint
- [RFC 7636](https://rfc.dk/rfc7636): PKCE (`S256` and `plain`)
- [RFC 7009](https://rfc.dk/rfc7009): Token revocation (`/revoke`)
- [RFC 7662](https://rfc.dk/rfc7662): Token introspection (`/introspect`)
- [RFC 7591](https://rfc.dk/rfc7591): Dynamic client registration (`/register`), with software statements
- [RFC 7592](https://rfc.dk/rfc7592): Reading, updating and deleting registered clients
- [RFC 8414](https://rfc.dk/rfc8414): Authorization server metadata (`/.well-known/oauth-authorization-server`)
- [RFC 7515](https://rfc.dk/rfc7515): JSON Web Signature
- [RFC 7517](https://rfc.dk/rfc7517): JSON Web Key (`/jwks` and client key sets)
- [RFC 7518](https://rfc.dk/rfc7518): JSON Web Algorithms (RS256, PS256, ES256, RS384, RS512, ES384 and HS256 for our tokens and from clients)
- [RFC 8037](https://rfc.dk/rfc8037): EdDSA (Ed25519) signatures and `OKP` keys, for our tokens and from clients
- [RFC 7516](https://rfc.dk/rfc7516): JSON Web Encryption (encrypted ID tokens)
- [RFC 7519](https://rfc.dk/rfc7519): JSON Web Token
- [RFC 7523](https://rfc.dk/rfc7523): JWT client authentication (`private_key_jwt`) and the JWT bearer grant used for on-behalf-of
- [RFC 9068](https://rfc.dk/rfc9068): JWT access tokens (`typ: at+jwt`)
- [RFC 8628](https://rfc.dk/rfc8628): Device authorization grant
- [RFC 8693](https://rfc.dk/rfc8693): Token exchange, with actor tokens and the `act` claim
- [RFC 8707](https://rfc.dk/rfc8707): Resource indicators (`resource`)
- [RFC 9101](https://rfc.dk/rfc9101): Signed request objects (`request`, and `request_uri` by reference)
- [RFC 9126](https://rfc.dk/rfc9126): Pushed authorization requests (`/par`)
- [JARM](https://openid.net/specs/oauth-v2-jarm.html): JWT Secured Authorization Response Mode for OAuth 2.0
- [RFC 9449](https://rfc.dk/rfc9449): DPoP, sender-constrained access and refresh tokens
- [RFC 7638](https://rfc.dk/rfc7638): JWK thumbprints, for DPoP key binding (`cnf.jkt`, `dpop_jkt`)
- [RFC 8705](https://rfc.dk/rfc8705): OAuth 2.0 mutual-TLS client authentication and certificate-bound access tokens
- [RFC 9207](https://rfc.dk/rfc9207): The `iss` authorization response parameter
- [RFC 8176](https://rfc.dk/rfc8176): Authentication method reference values (`amr`: `pwd`, `otp`, `hwk`, `user`, `mfa`)
- [RFC 4226](https://rfc.dk/rfc4226): HOTP, the basis of TOTP
- [RFC 6238](https://rfc.dk/rfc6238): TOTP second factor
- [RFC 8949](https://rfc.dk/rfc8949): CBOR, for WebAuthn attestations
- [RFC 9562](https://rfc.dk/rfc9562): Name-based UUIDs for Entra object IDs
- [RFC 7643](https://rfc.dk/rfc7643): SCIM core schema, for [provisioning](provisioning.md) users and groups
- [RFC 7644](https://rfc.dk/rfc7644): SCIM protocol, as a client: create, look up, `PATCH` and `DELETE`

**Other specifications**

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), including the implicit and hybrid flows and the `claims` request parameter
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html)
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html)
- [OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html), poll and ping modes
- [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) and [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html), per client; no signed introspection responses
- [OAuth 2.0 Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html) and [Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)
- [SAML 2.0](https://docs.oasis-open.org/security/saml/v2.0/) (OASIS): Web Browser SSO with the HTTP-Redirect and HTTP-POST bindings, IdP-initiated SSO, metadata, and Single Logout with the HTTP-Redirect, HTTP-POST and SOAP bindings
- [SOAP 1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/) (W3C note), for the SAML SOAP binding of Single Logout
- [REFEDS MFA Profile](https://refeds.org/profile/mfa), for SAML requests and assertions that ask for or report MFA
- [XML Signature](https://www.w3.org/TR/xmldsig-core1/), [Canonical XML 1.0](https://www.w3.org/TR/xml-c14n/), [Exclusive XML Canonicalization](https://www.w3.org/TR/xml-exc-c14n/) and [XML Encryption 1.1](https://www.w3.org/TR/xmlenc-core1/) (W3C), for SAML
- [Web Authentication (WebAuthn)](https://www.w3.org/TR/webauthn-2/) (W3C), for passkeys
