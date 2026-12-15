# Known limitations

What IdPify does not do, by area.

- Authorization codes, sign-ins in progress and Single Logout state are always in memory. Sessions and refresh tokens are too, unless `sessions.persist` is on.
- SAML: Canonical XML 1.1 and detached or non-root signature references are not supported. Real SPs use C14N 1.0 or exclusive C14N with an enveloped signature on the message. IdPify signs with RSA-SHA256 only.
- SAML encrypted identifiers: no `BaseID` or `NewID`; the only thing IdPify decrypts is an `EncryptedID` in a LogoutRequest; its signing key is also its encryption key.
- SAML front-channel SLO: an SP that never answers leaves the browser on that SP. SOAP SLO is SOAP 1.1 for logout messages only (no SOAP 1.2, Artifact binding or other SOAP messages), one call at a time without retries, and without TLS client certificates.
- DPoP: only userinfo checks bound tokens (introspection reports `cnf`, and your API checks the proof itself); no binding of tokens from the authorization endpoint; nonces are reusable for five minutes and, like used proofs, forgotten on restart; proofs with RS256, PS256 and ES256 only.
- CIBA: poll and ping only (no push mode), no `user_code`, `login_hint_token` or signed authentication requests, no Entra tenant path; the user answers on the account page, never on a phone; requests are in memory and pings are not retried.
- OIDC: no session management (`check_session_iframe`). Front-channel logout can't tell whether a frame worked. Back-channel logout tokens are sent once, without retries. Request objects by value or pushed to `/par` only (no `request_uri` by reference, no encryption); no mutual-TLS client authentication. Dynamic client registration has no software statements. No JARM.
- Token exchange: no actor tokens, `resource` indicators or custom App ID URIs; a subject token whose `aud` is an array (as Auth0's can be) is not exchanged.
- CORS: no credentialed requests (`Access-Control-Allow-Credentials`); `allowed_origins` takes a subdomain wildcard (`https://*.example.com`) but no other patterns. Silent sign-in in an iframe (`response_mode=web_message`) only under the Auth0 profile.
- Account lockout: per account rather than per IP address, passwords only (no second-factor lockout), in memory.
- Key rotation (by hand or on a schedule) keeps at most two keys per algorithm, and rotates every algorithm at once.
- Provisioning: a fixed attribute mapping (no custom expressions), no scheduled cycles, quarantine or retries; groups are never deleted; IdPify is only a SCIM client (no `/scim` endpoint of its own); the request log is in memory.
- Account picker: only under the Entra and Google profiles, only at the OIDC authorization endpoint; sign-out ends one account at a time; no `domain_hint` and no Google "Sign out of all accounts" (see [Account picker](profiles.md#account-picker-entra-and-google)).
- One emulation profile per server, chosen in the config file (not in the admin UI, and not per client). An app that uses two providers is tested against two IdPify instances.
- Cognito profile: no user pool API, identity pools, Lambda triggers or federation; access tokens stay valid after their refresh token is revoked.
- Okta profile: one authorization server per server; no Management, Authentication or Identity Engine APIs; the access-token `sub` is always the username.
- Google profile: sign-in only (no other Google APIs or scopes, and no `oauth2/v2/userinfo` shape), no One Tap or Google Identity Services, no service-account tokens, no `/device/code` path (use `/device_authorization`), and no "refresh token on first consent only" bookkeeping (the `google_no_refresh_token` fault stands in for it).
- Firebase profile: of the Identity Toolkit, only email-and-password sign-in, TOTP as a second factor, account lookup and token refresh, for one client, with `INVALID_LOGIN_CREDENTIALS` for every failed sign-in (no `EMAIL_NOT_FOUND` or `INVALID_PASSWORD`); no sign-up or account changes, other sign-in methods, custom tokens, session cookies, tenants or Admin SDK user management, and toolkit refresh tokens expire. The Admin SDKs' key URL is fixed, so a test points it at IdPify (see [Replacing Firebase Authentication](profiles.md#replacing-firebase-authentication)).
- Auth0 profile: no Management API, Actions or Universal Login; silent authentication across sites only over https and in browsers that allow third-party cookies (as with Auth0), no `web_message_uri`/`web_message_target` or `_compat` cookies; access tokens keep `typ` `at+jwt`; opaque access tokens are in memory only.
- Token signing: RS256, PS256 and ES256 only (no RS384/RS512, ES384/ES512, EdDSA, or HS256 with the client secret). Userinfo responses are not signed, and ID tokens are not encrypted.
