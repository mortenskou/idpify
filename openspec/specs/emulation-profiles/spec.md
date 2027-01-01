# emulation-profiles Specification

## Purpose
Emulation profiles that make IdPify present a hosted identity provider's surface (issuer, paths, claims, grants, errors and faults): the shared rules, and Entra ID, Amazon Cognito, Okta, Auth0, Google Sign-In and Firebase Authentication.

## Requirements

### Requirement: Profile setting
The configuration SHALL accept an optional `emulate.profile`: `none` or empty (no profile, the default) or the name of a profile; the profiles are `entra`, `cognito`, `okta`, `auth0`, `google`, `firebase` and `keycloak`. A profile's settings SHALL be an object under `emulate` named after the profile. Loading MUST fail naming `emulate.profile` and listing the accepted values for any other value, and MUST fail naming the setting when the chosen profile lacks a required setting.

#### Scenario: Entra profile chosen
- **GIVEN** `emulate.profile` is `entra` and `emulate.entra.tenant_id` is `6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC`
- **WHEN** the configuration is loaded and a client completes the code flow
- **THEN** loading succeeds and the ID token's `iss` is `{issuer}/6f1c2e4a-0b9d-4c3e-8a7f-123456789abc/v2.0` and its `tid` is `6f1c2e4a-0b9d-4c3e-8a7f-123456789abc`

#### Scenario: Profile from an environment variable
- **GIVEN** `emulate.profile` is `${IDPIFY_PROFILE:-none}`, `emulate.entra.tenant_id` is a GUID `T`, and `IDPIFY_PROFILE` is `entra`
- **WHEN** the configuration is loaded and `/T/v2.0/.well-known/openid-configuration` is requested
- **THEN** the response is 200 with `issuer` `{issuer}/T/v2.0`

#### Scenario: Unknown profile
- **WHEN** `emulate.profile` is `example` or `Entra`
- **THEN** loading fails with a message naming `emulate.profile`, the value and the accepted values `none`, `entra` and `keycloak`

#### Scenario: Chosen profile without its settings
- **WHEN** `emulate.profile` is `entra` and `emulate.entra.tenant_id` is missing or empty
- **THEN** loading fails naming `emulate.entra.tenant_id`

#### Scenario: Settings of a profile that is not chosen are checked
- **WHEN** `emulate.profile` is `none` and `emulate.entra.tenant_id` is `contoso.onmicrosoft.com`
- **THEN** loading fails naming `emulate.entra.tenant_id`

#### Scenario: Unknown setting under emulate
- **WHEN** the `emulate` block has a member `tenant_id` or `example`
- **THEN** loading fails naming the unknown field

### Requirement: Without a profile nothing changes
With no profile, IdPify SHALL behave exactly as a server without an `emulate` block: tokens, discovery, routes, SAML assertions and the admin overview carry nothing from any profile, and every profile path MUST be 404.

#### Scenario: Explicit none
- **GIVEN** `emulate.profile` is `none` and `emulate.entra.tenant_id` is a valid GUID `T`
- **WHEN** a client completes the code flow and requests `/T/v2.0/.well-known/openid-configuration` and `/common/userrealm/alice`
- **THEN** the ID token's `iss` is the configured issuer and it has no `oid`, `tid` or `ver`, and both paths are 404

#### Scenario: Empty profile from an unset variable
- **GIVEN** `emulate.profile` is `${IDPIFY_PROFILE:-}` and `IDPIFY_PROFILE` is not set
- **WHEN** the configuration is loaded and root discovery is requested
- **THEN** loading succeeds and the discovery `issuer` is the configured issuer

### Requirement: Earlier Entra setting keeps working
A configuration with `entra.tenant_id` and no `emulate.profile` or `emulate.entra.tenant_id` SHALL behave exactly as `emulate.profile` `entra` with that tenant ID, and the server SHALL log a warning at start that names `emulate.entra.tenant_id` as the replacement. Loading MUST fail naming both settings when `entra.tenant_id` is set together with either of them.

#### Scenario: Old and new form give the same tokens
- **GIVEN** two servers in memory with the same users and clients, one with `entra.tenant_id` `T`, the other with `emulate.profile` `entra` and `emulate.entra.tenant_id` `T`
- **WHEN** `alice` completes the code flow at `/T/oauth2/v2.0/authorize` on each
- **THEN** both ID tokens have `iss` `{issuer}/T/v2.0`, `tid` `T`, `ver` `2.0` and the same `oid`

#### Scenario: Deprecation warning
- **GIVEN** `entra.tenant_id` `T`
- **WHEN** the server starts
- **THEN** the log has a line at level WARN that names `entra.tenant_id` and `emulate.entra.tenant_id`, and with the new form no such line is logged

#### Scenario: Both forms
- **WHEN** `entra.tenant_id` is set together with `emulate.profile` `entra`, or together with `emulate.entra.tenant_id`, even to the same GUID
- **THEN** loading fails with a message naming `entra.tenant_id` and `emulate`

### Requirement: One OIDC issuer per server
The chosen profile SHALL decide the one OIDC issuer of the server. Every token the server issues, whichever endpoint or grant issued it (root or profile endpoint, code flow, client credentials, device flow, token exchange, the test API, back-channel logout tokens), SHALL carry it, and the server's own endpoints MUST refuse an access token or ID token hint with any other issuer.

#### Scenario: Test API token under a profile
- **GIVEN** `emulate.profile` `entra` with tenant ID `T` and a test API key
- **WHEN** `/test/token` is asked for tokens for `alice` and `web` with `scope=openid`
- **THEN** the ID token and the access token have `iss` `{issuer}/T/v2.0` and `tid` `T`, and `/userinfo` accepts the access token

#### Scenario: Token with the configured issuer refused under a profile
- **GIVEN** `emulate.profile` `entra` with tenant ID `T`
- **WHEN** `/introspect` receives, from an authenticated client, an access token signed by the server's current key whose `iss` is the configured issuer
- **THEN** the response is 200 with `active` `false`

### Requirement: Profile paths leave IdPify's own paths alone
A profile's endpoints SHALL be served only at fixed paths, registered only while that profile is chosen. With any profile, IdPify's pages, static files, health check, test API, SAML endpoints and root OIDC endpoints SHALL answer as they do without a profile, except the root paths a profile presents as its provider's (A profile's provider surface follows its provider), and a path that only resembles a profile path MUST be 404.

#### Scenario: Own paths unchanged (all profiles)
- **GIVEN** `emulate.profile` `entra` with tenant ID `T`
- **WHEN** a client requests `/static/app.js`, `/healthz`, `/login`, `/saml/metadata` and `/.well-known/openid-configuration`
- **THEN** the responses are 200, the metadata's `entityID` is the configured issuer, and root discovery lists `{issuer}/authorize` and `{issuer}/token`

#### Scenario: Look-alike paths (all profiles)
- **GIVEN** `emulate.profile` `entra` with tenant ID `T`
- **WHEN** a client requests `/static/v2.0/.well-known/openid-configuration`, `/account/oauth2/v2.0/authorize` or `/T/oauth2/v2.0/authorize/extra`
- **THEN** each response is 404

### Requirement: The profile is shown to administrators
The admin overview SHALL show an "Emulation profile" row in its Instance card with the chosen provider's name, or "None" without a profile, as plain text without provider logos, colours or other branding.

#### Scenario: Profile on the overview (all profiles)
- **GIVEN** `emulate.profile` `entra` with tenant ID `T`
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card has the row "Emulation profile" with "Entra ID", and the OpenID Connect card still lists the Entra authority and tenant discovery URL

#### Scenario: No profile on the overview
- **GIVEN** no `emulate` block and no `entra` block
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card has the row "Emulation profile" with "None" and the page has no "Entra authority"

#### Scenario: Not an administrator (all profiles)
- **GIVEN** `emulate.profile` `entra` and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: The startup log names the profile
The log line that reports the server listening SHALL carry the chosen profile's name, or `none`.

#### Scenario: Profile in the startup log (all profiles)
- **GIVEN** `emulate.profile` `entra` with a tenant ID
- **WHEN** the binary starts
- **THEN** the "idpify listening" log line has `profile=entra`

#### Scenario: No profile in the startup log
- **GIVEN** no `emulate` block, or only `entra.tenant_id`
- **WHEN** the binary starts
- **THEN** the "idpify listening" log line has `profile=none`, or `profile=entra` for the earlier Entra setting

### Requirement: A profile's provider surface follows its provider
Under a profile, the provider's paths (the profile's own paths, and the root token, revocation and discovery paths a profile presents as its provider's) SHALL offer only what the provider offers: a grant it lacks MUST be refused as the provider refuses it, its discovery MUST NOT list what it lacks, and a DPoP proof SHALL be ignored where it lacks DPoP. IdPify's other root paths and the test API SHALL answer as without a profile.

#### Scenario: Root paths keep every feature
- **GIVEN** Entra tenant ID `T`, CIBA on, `api-a` allowed to exchange, and an access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` sends an RFC 8693 exchange to `/T/oauth2/v2.0/token` and then to `/token`, and the test API issues a token for `alice`
- **THEN** the first answers 400 `unsupported_grant_type`, the second 200 with an access token, and the test API 200

#### Scenario: DPoP ignored where the provider lacks it
- **GIVEN** Entra tenant ID `T`, client `web` and a valid DPoP proof of key `K` for each URL
- **WHEN** `web` redeems a code at `/T/oauth2/v2.0/token` with a proof, and another code at `/token` with a proof
- **THEN** the first response is 200 with `token_type` `Bearer` and an access token without `cnf`, and the second has `token_type` `DPoP` and `cnf.jkt` the thumbprint of `K`

#### Scenario: Test API under a provider without the grant
- **GIVEN** the Google profile and the test API key
- **WHEN** `POST /test/token` asks for a token for `alice` and `web` sends `grant_type=client_credentials` to `/token`
- **THEN** the test API answers 200 with tokens, and `/token` answers 400 `unsupported_grant_type`

### Requirement: Tenant setting
The configuration SHALL accept an optional tenant ID, as `emulate.entra.tenant_id` with `emulate.profile` `entra`, or in the earlier form `entra.tenant_id` (see emulation-profiles). It MUST be a GUID in the form `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` with hexadecimal digits in any letter case, stored in lower case. Loading MUST fail, naming the setting, for any other value. Without the Entra profile, tokens, discovery, routes and SAML assertions SHALL be exactly as before.

#### Scenario: Valid tenant ID
- **GIVEN** `entra.tenant_id` is `6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC`
- **WHEN** the configuration is loaded
- **THEN** the tenant ID is `6f1c2e4a-0b9d-4c3e-8a7f-123456789abc`

#### Scenario: Valid tenant ID in the profile settings
- **GIVEN** `emulate.profile` is `entra` and `emulate.entra.tenant_id` is `6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC`
- **WHEN** the configuration is loaded
- **THEN** the tenant ID is `6f1c2e4a-0b9d-4c3e-8a7f-123456789abc`

#### Scenario: Invalid tenant ID
- **WHEN** `entra.tenant_id` is `contoso.onmicrosoft.com` or `6f1c2e4a0b9d4c3e8a7f123456789abc`
- **THEN** loading fails naming `entra.tenant_id`

#### Scenario: No tenant ID
- **GIVEN** no `entra` block and no `emulate` block
- **WHEN** a client completes the code flow and requests `/{any-guid}/v2.0/.well-known/openid-configuration`
- **THEN** the ID token's `iss` is the configured issuer, it has no `oid` or `tid`, and the tenant discovery path is 404

### Requirement: Tenant issuer
With a tenant ID, the OIDC issuer SHALL be `{issuer}/{tenant_id}/v2.0` in ID tokens, access tokens, introspection responses and the `iss` authorization response parameter. Access tokens and ID token hints MUST be accepted only with that issuer. The SAML entity ID SHALL stay the configured issuer.

#### Scenario: Tokens carry the tenant issuer
- **GIVEN** tenant ID `T`
- **WHEN** a client completes the code flow through the root endpoints
- **THEN** the callback's `iss`, the ID token's `iss` and the access token's `iss` are `{issuer}/T/v2.0`, and userinfo accepts the access token

#### Scenario: Token with the plain issuer refused (Entra)
- **GIVEN** tenant ID `T`
- **WHEN** userinfo receives an access token signed by the server's key whose `iss` is the configured issuer without the tenant path
- **THEN** the response is 401 `invalid_token`

#### Scenario: SAML entity ID unchanged (Entra)
- **GIVEN** tenant ID `T`
- **WHEN** the SAML metadata is requested
- **THEN** its `entityID` is the configured issuer

### Requirement: Entra-shaped endpoints
With a tenant ID, the system SHALL serve, for `{tenant}` equal to the tenant ID, `common` or `organizations`: discovery at `/{tenant}/v2.0/.well-known/openid-configuration`, authorization at `/{tenant}/oauth2/v2.0/authorize`, the token endpoint at `/{tenant}/oauth2/v2.0/token`, logout at `/{tenant}/oauth2/v2.0/logout`, and the key set at `/{tenant}/discovery/v2.0/keys`, each behaving like its root counterpart except as this capability says. Any other `{tenant}` MUST be 404.

#### Scenario: Tenant discovery
- **GIVEN** tenant ID `T`
- **WHEN** a client requests `/T/v2.0/.well-known/openid-configuration`
- **THEN** the `issuer` is `{issuer}/T/v2.0`, the authorization, token, logout and key set URLs are the `/T/…` paths above, and the other fields equal the root document's apart from the members Entra's discovery does not have

#### Scenario: Multi-tenant discovery
- **GIVEN** tenant ID `T`
- **WHEN** a client requests `/common/v2.0/.well-known/openid-configuration` or `/organizations/v2.0/.well-known/openid-configuration`
- **THEN** the `issuer` is `{issuer}/{tenantid}/v2.0` literally and the endpoint URLs use `/common/…` or `/organizations/…`

#### Scenario: Code flow through tenant endpoints
- **GIVEN** tenant ID `T`
- **WHEN** a client starts at `/T/oauth2/v2.0/authorize`, the user signs in, and the client redeems the code at `/common/oauth2/v2.0/token`
- **THEN** the token response is 200 and the ID token verifies with the key from `/T/discovery/v2.0/keys`

#### Scenario: Unknown tenant
- **GIVEN** tenant ID `T`
- **WHEN** a client requests discovery, authorization or the token endpoint under `/consumers/…` or another GUID
- **THEN** the response is 404

### Requirement: User realm discovery
With a tenant ID, the system SHALL answer `GET /common/userrealm/{username}` with JSON whose `account_type` is `Managed`, for any username, known or not, so that MSAL's password flow continues at the token endpoint and the answer reveals nothing about which users exist. Without a tenant ID the path MUST be 404.

#### Scenario: Managed realm
- **GIVEN** tenant ID `T`
- **WHEN** a client requests `/common/userrealm/alice?api-version=1.0` and `/common/userrealm/nobody@x.test?api-version=1.0`
- **THEN** both responses are 200 with the same JSON, whose `account_type` is `Managed`

#### Scenario: No realm without a tenant
- **GIVEN** no tenant ID
- **WHEN** a client requests `/common/userrealm/alice`
- **THEN** the response is 404

### Requirement: Entra claims
With a tenant ID, ID tokens, access tokens and userinfo for a user SHALL carry `oid` and `tid`, and ID and access tokens SHALL carry `ver` `2.0`. `oid` SHALL be the user ID in lower case when it is a GUID, and otherwise a name-based GUID derived from the tenant ID and the user ID, so it is the same whenever the user ID is. A `client_credentials` access token SHALL carry `tid`, `ver`, `idtyp` `app` and an `oid` derived from the client ID.

#### Scenario: User with a GUID ID
- **GIVEN** tenant ID `T` and a user whose ID is `0b5e…` (a GUID)
- **WHEN** tokens are issued for the user
- **THEN** the ID token, access token and userinfo have `oid` equal to that ID and `tid` `T`, and the tokens have `ver` `2.0`

#### Scenario: Derived object ID is stable
- **GIVEN** tenant ID `T` and a user whose ID is `alice-1`
- **WHEN** the server is started twice in memory and tokens are issued for the user each time
- **THEN** `oid` is the same GUID both times and differs from the `oid` derived for `bob-1`

#### Scenario: App-only token
- **GIVEN** tenant ID `T`
- **WHEN** a confidential client requests `client_credentials`
- **THEN** the access token has `tid` `T`, `ver` `2.0`, `idtyp` `app` and a GUID `oid`

#### Scenario: Custom claim does not override (Entra)
- **GIVEN** tenant ID `T` and a user with a custom claim `oid` of `x`
- **WHEN** tokens are issued
- **THEN** the token's `oid` is the derived GUID, not `x`

### Requirement: Entra SAML attribute names
With a tenant ID, SAML assertions SHALL also carry, under Entra's claim URIs, the object identifier (`oid`), the tenant ID, the name (username), the email address, the display name and the groups when the user has them, and the role values from a `roles` custom claim. The existing attributes SHALL stay.

#### Scenario: Entra attributes
- **GIVEN** tenant ID `T` and a user with an email address, a display name, a group and a custom claim `roles` of `["Admin"]`
- **WHEN** the user signs in to a service provider
- **THEN** the assertion has `http://schemas.microsoft.com/identity/claims/objectidentifier`, `http://schemas.microsoft.com/identity/claims/tenantid` (`T`), `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, `http://schemas.microsoft.com/identity/claims/displayname`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and `http://schemas.microsoft.com/ws/2008/06/identity/claims/role` (`Admin`), and still has `uid` and `email`

#### Scenario: No tenant, no Entra attributes
- **GIVEN** no tenant ID
- **WHEN** the user signs in to a service provider
- **THEN** the assertion has no attribute whose name starts with `http://schemas.microsoft.com/`

### Requirement: Grants and discovery as Entra's
At the tenant token endpoints, the grants Entra lacks, RFC 8693 token exchange and CIBA, MUST be answered 400 `unsupported_grant_type` with an `error_description` starting `AADSTS70003: `, `error_codes` `[70003]`, `timestamp`, `trace_id` and `correlation_id`. Tenant discovery SHALL have no `grant_types_supported` and no introspection, revocation, registration, PAR, CIBA or DPoP members, as Entra's has none.

#### Scenario: Grant Entra lacks at the tenant endpoint
- **GIVEN** tenant ID `T`, CIBA on with an approved request of `bank` for `alice`, and `api-a` allowed to exchange with an access token for `alice` addressed to it
- **WHEN** `bank` polls `/T/oauth2/v2.0/token` with the CIBA grant, and `api-a` sends an RFC 8693 exchange there
- **THEN** both answer 400 with `error` `unsupported_grant_type`, `error_codes` `[70003]` and an `error_description` starting `AADSTS70003: `, and the CIBA request still answers 200 when polled at `/token`

#### Scenario: Grants Entra has stay
- **GIVEN** tenant ID `T`, the device flow and the password grant on, and `api-a` allowed to exchange
- **WHEN** clients use the authorization code, refresh token, client credentials, device code, password and on-behalf-of grants at `/T/oauth2/v2.0/token`
- **THEN** each answers 200 as at `/token`

#### Scenario: Tenant discovery leaves out what Entra lacks
- **GIVEN** tenant ID `T`, with registration, CIBA and the device flow on
- **WHEN** a client requests `/T/v2.0/.well-known/openid-configuration`
- **THEN** it has `device_authorization_endpoint` and no `grant_types_supported`, `introspection_endpoint`, `revocation_endpoint`, `registration_endpoint`, `pushed_authorization_request_endpoint`, `backchannel_authentication_endpoint` or `dpop_signing_alg_values_supported`

### Requirement: Entra refresh tokens serve every agreed API
Under the Entra profile, a refresh SHALL issue an access token for the API its `scope` names (the first one when it names several), or the original grant's API when it names none, if the client may get that API and, when it asks for consent, the user agreed to it. Otherwise it MUST get `invalid_grant` with `AADSTS65001`, and an API scope the API does not expose `invalid_scope` with `AADSTS70011`.

#### Scenario: Refresh for another API
- **GIVEN** Entra tenant ID `T`, APIs `api-b` and `api-c` exposing `read`, and a refresh token of `web` for `alice` from a code granted for `openid offline_access api://api-b/read`
- **WHEN** `web` refreshes it at `/T/oauth2/v2.0/token` with `scope=openid offline_access api://api-c/read`, and then with `scope=api://api-c/read api://api-b/read`
- **THEN** both answer 200; the first access token has `aud` `api-c` and `scp` `read`, with a `refresh_token` and an `id_token`; the second has `aud` `api-c`

#### Scenario: API the user has not agreed to
- **GIVEN** Entra tenant ID `T`, APIs `api-b` and `api-c` exposing only `read`, client `web` set to ask for consent, and `alice`'s refresh token from a consent to `openid offline_access api://api-b/read` only
- **WHEN** `web` refreshes it with `scope=api://api-c/read`, and with `scope=api://api-b/delete`
- **THEN** the first answers 400 `invalid_grant` with `error_codes` `[65001]`, the second 400 `invalid_scope` with `error_codes` `[70011]`, and the refresh token still works for `api://api-b/read`

### Requirement: Entra refresh tokens stay valid after use
Under the Entra profile, each refresh SHALL return a new refresh token while `offline_access` stays and MUST leave the one used valid until it expires or is revoked, as Entra does. Without a configured `refresh_token_ttl`, each refresh token SHALL expire 90 days after its own issue; an expired one MUST get `invalid_grant` with `AADSTS700082`.

#### Scenario: Old refresh token still works
- **GIVEN** Entra tenant ID `T` and a refresh token `R1` of `web` for `alice`
- **WHEN** `web` refreshes `R1`, gets `R2`, and then refreshes `R1` again and `R2`
- **THEN** all three answer 200, each with a refresh token different from the one sent

#### Scenario: Lifetime and expiry
- **GIVEN** Entra tenant ID `T`, no `refresh_token_ttl`, a refresh token `R1` issued at day 0 and `R2` from refreshing it at day 60
- **WHEN** at day 91 (test clock) `web` refreshes `R1` and `R2`
- **THEN** `R1` answers 400 `invalid_grant` with `error_codes` `[700082]` and `R2` answers 200

### Requirement: Single-page-app refresh tokens last 24 hours
Under the Entra profile, a code redeemed with an `Origin` header (cross-origin redemption, which Entra allows only for single-page-app redirect URIs) SHALL give a refresh token that expires 24 hours after that redemption, or sooner with a shorter `refresh_token_ttl`, and every refresh token from it MUST keep that expiry; afterwards it MUST get `invalid_grant` with `AADSTS700084`.

#### Scenario: SPA refresh token expires after a day
- **GIVEN** Entra tenant ID `T`, public client `spa` with redirect URI `https://app.test/cb`, and a code for `alice` redeemed at `/T/oauth2/v2.0/token` with `Origin: https://app.test`
- **WHEN** `spa` refreshes with `Origin: https://app.test` after 23 hours and gets a new refresh token, and refreshes that one after 25 hours
- **THEN** the first answers 200 and the second 400 `invalid_grant` with `error_codes` `[700084]`

#### Scenario: Same client without Origin
- **GIVEN** Entra tenant ID `T`, no `refresh_token_ttl`, and a code for public client `cli` redeemed without an `Origin` header
- **WHEN** `cli` refreshes after 25 hours
- **THEN** the response is 200

### Requirement: Credential changes revoke as in Entra
Under the Entra profile, a user changing their own password MUST revoke their public clients' refresh tokens from sign-ins that used a password, and an administrator setting it MUST revoke all their public clients' refresh tokens. Confidential clients' refresh tokens SHALL stay valid, as SHALL every refresh token when the user signs out. A revoked one MUST get `invalid_grant` with `AADSTS50173`.

#### Scenario: User changes the password
- **GIVEN** Entra tenant ID `T`, and refresh tokens for `alice` of public client `cli` from a password sign-in, of public client `cli2` from a passkey sign-in, and of confidential client `web` from a password sign-in
- **WHEN** `alice` changes her password on the account page and each client refreshes
- **THEN** `cli` gets 400 `invalid_grant` with `error_codes` `[50173]`, and `cli2` and `web` get 200

#### Scenario: Administrator sets the password
- **GIVEN** the same three refresh tokens
- **WHEN** an administrator sets `alice`'s password and each client refreshes
- **THEN** `cli` and `cli2` get 400 `invalid_grant` with `error_codes` `[50173]`, and `web` gets 200

#### Scenario: Sign-out leaves refresh tokens
- **GIVEN** the same three refresh tokens
- **WHEN** `alice` signs out at `/T/oauth2/v2.0/logout` and each client refreshes
- **THEN** all three answer 200

### Requirement: Refresh errors in Entra's shape
At the Entra tenant token endpoints, a refused refresh SHALL answer 400 with `error`, an `error_description` starting `AADSTS<code>: ` and ending with trace, correlation and timestamp lines, `error_codes` `[<code>]`, `timestamp`, `trace_id` and `correlation_id`. Besides the codes above: 9002313 for an unknown token, 70000 for another client's token, 50057 for a disabled user, 50034 for a deleted one.

#### Scenario: Error body (Entra)
- **GIVEN** Entra tenant ID `T`, a refresh token of `web` for `alice`, and confidential client `other`
- **WHEN** `web` sends an unknown refresh token, `other` sends `web`'s, and, after `alice` is disabled, `web` sends its own, each to `/T/oauth2/v2.0/token`
- **THEN** they answer 400 `invalid_grant` with `error_codes` `[9002313]`, `[70000]` and `[50057]`, each `error_description` starting with `AADSTS` and its code and containing `Trace ID:`, and each `trace_id` and `correlation_id` a GUID

#### Scenario: Root token endpoint keeps IdPify's errors
- **GIVEN** Entra tenant ID `T`
- **WHEN** `web` sends an unknown refresh token to `/token`
- **THEN** the response is 400 `invalid_grant` without `error_codes`

### Requirement: Refresh tokens of a re-enabled user work again
Under the Entra profile, a refresh token of a disabled user MUST get `invalid_grant` with `AADSTS50057` at the tenant token endpoints and be reported inactive, and SHALL work again once the user is enabled, as Entra keeps refresh tokens until they are revoked. A deleted user's refresh token MUST get `AADSTS50034`.

#### Scenario: Disabled, then enabled again (Entra)
- **GIVEN** Entra tenant ID `T` and a refresh token of `web` for `alice`
- **WHEN** an administrator disables `alice`, `web` refreshes at `/T/oauth2/v2.0/token`, the administrator enables `alice` again, and `web` refreshes again
- **THEN** the first answer is 400 `invalid_grant` with `error_codes` `[50057]` and the second is 200

#### Scenario: Deleted
- **GIVEN** Entra tenant ID `T` and a refresh token of `web` for `alice`
- **WHEN** `alice` is deleted through the test API and `web` refreshes at `/T/oauth2/v2.0/token`
- **THEN** the response is 400 `invalid_grant` with `error_codes` `[50034]`, and introspection reports the token inactive

### Requirement: Cognito profile setting
The configuration SHALL accept `cognito` as `emulate.profile`, with the setting `emulate.cognito.user_pool_id`. The pool ID MUST be a region (two lower-case letters, optionally `gov-`, a word and a digit, as `us-east-1` or `us-gov-west-1`), an underscore and one or more ASCII letters or digits. Loading MUST fail naming the setting for any other value, whether or not the profile is chosen.

#### Scenario: Cognito profile chosen
- **GIVEN** `emulate.profile` is `cognito` and `emulate.cognito.user_pool_id` is `us-east-1_Example1`
- **WHEN** the configuration is loaded and `alice` completes the code flow with `scope=openid`
- **THEN** loading succeeds and the ID token's `iss` is `{issuer}/us-east-1_Example1`

#### Scenario: Missing pool ID
- **WHEN** `emulate.profile` is `cognito` and `emulate.cognito.user_pool_id` is missing or empty
- **THEN** loading fails naming `emulate.cognito.user_pool_id`

#### Scenario: Malformed pool ID
- **WHEN** `emulate.cognito.user_pool_id` is `Example1`, `us-east-1-Example1`, `US-EAST-1_Example1` or `us-east-1_Ex/ample`, with `emulate.profile` `cognito` or `none`
- **THEN** loading fails naming `emulate.cognito.user_pool_id`

#### Scenario: Profile name in the accepted values (Cognito)
- **WHEN** `emulate.profile` is `Cognito`
- **THEN** loading fails with a message naming `emulate.profile` whose accepted values include `cognito`

### Requirement: Pool issuer
With the Cognito profile, the OIDC issuer SHALL be `{issuer}/{user_pool_id}` in every token the server issues, in discovery and in the `iss` authorization response parameter, and the server's own endpoints MUST refuse an access token with any other issuer. The SAML entity ID SHALL stay the configured issuer.

#### Scenario: Issuer with Cognito's host
- **GIVEN** `issuer` is `https://cognito-idp.us-east-1.amazonaws.com` and the Cognito profile with pool `us-east-1_Example1`
- **WHEN** `/test/token` issues tokens for `alice` and `web` with `scope=openid`
- **THEN** the ID token's and the access token's `iss` are `https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example1`

#### Scenario: Token with the plain issuer refused (Cognito)
- **GIVEN** the Cognito profile with pool `P`
- **WHEN** `/oauth2/userInfo` receives an access token signed by the server's current key whose `iss` is the configured issuer without `/P`
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

#### Scenario: SAML entity ID unchanged (Cognito)
- **GIVEN** the Cognito profile with pool `P`
- **WHEN** the SAML metadata is requested
- **THEN** its `entityID` is the configured issuer

### Requirement: Pool discovery and key set
With the Cognito profile, the system SHALL serve a discovery document at `/{user_pool_id}/.well-known/openid-configuration` and the key set at `/{user_pool_id}/.well-known/jwks.json`. The document's endpoints SHALL be the configured issuer followed by `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userInfo` and `/oauth2/revoke`, and its `jwks_uri` the pool key-set URL. Any other pool ID in these paths MUST be 404.

#### Scenario: Pool discovery
- **GIVEN** the Cognito profile with pool `us-east-1_Example1`
- **WHEN** a client requests `/us-east-1_Example1/.well-known/openid-configuration`
- **THEN** the response is 200 with `issuer` `{issuer}/us-east-1_Example1`, `authorization_endpoint` `{issuer}/oauth2/authorize`, `token_endpoint` `{issuer}/oauth2/token`, `userinfo_endpoint` `{issuer}/oauth2/userInfo`, `revocation_endpoint` `{issuer}/oauth2/revoke` and `jwks_uri` `{issuer}/us-east-1_Example1/.well-known/jwks.json`

#### Scenario: Key set at the pool path
- **GIVEN** the Cognito profile with pool `P`
- **WHEN** a client requests `/P/.well-known/jwks.json`
- **THEN** the response is 200 and equals the document at `/jwks`, and an ID token from the code flow verifies with a key from it

#### Scenario: Other pool ID
- **GIVEN** the Cognito profile with pool `us-east-1_Example1`
- **WHEN** a client requests `/us-east-1_Other/.well-known/openid-configuration` or `/us-east-1_Other/.well-known/jwks.json`
- **THEN** each response is 404

#### Scenario: Without the profile (Cognito)
- **GIVEN** `emulate.profile` is `none` and `emulate.cognito.user_pool_id` is `us-east-1_Example1`
- **WHEN** a client requests `/us-east-1_Example1/.well-known/openid-configuration`, `/oauth2/authorize` or `/oauth2/userInfo`
- **THEN** each response is 404

### Requirement: Managed-login endpoints
With the Cognito profile, the system SHALL serve `/oauth2/authorize` (GET), `/oauth2/token` (POST), `/oauth2/userInfo` and `/oauth2/revoke` (POST), each behaving like its root counterpart except where this capability says otherwise. A path that only resembles one of them MUST be 404, and IdPify's own paths SHALL be unchanged.

#### Scenario: Code flow through the managed-login endpoints
- **GIVEN** the Cognito profile and a client `web`
- **WHEN** `web` starts at `/oauth2/authorize` with `response_type=code` and `scope=openid email`, `alice` signs in, and `web` redeems the code at `/oauth2/token`
- **THEN** the token response is 200 with an ID token, an access token and a refresh token, and `/oauth2/userInfo` with the access token is 200

#### Scenario: Look-alike paths (Cognito)
- **GIVEN** the Cognito profile
- **WHEN** a client requests `/oauth2/authorize/extra`, `/oauth2/userinfo/x` or `/static/oauth2/token`
- **THEN** each response is 404

#### Scenario: Own paths unchanged (Cognito)
- **GIVEN** the Cognito profile
- **WHEN** a client requests `/login`, `/authorize` with a valid request, `/userinfo` with a valid access token and `/.well-known/openid-configuration`
- **THEN** they answer as without a profile, and root discovery lists `{issuer}/authorize` and `{issuer}/token`

### Requirement: Cognito ID token claims
With the Cognito profile, every ID token for a user SHALL carry `token_use` `id`, `cognito:username` (the username), `origin_jti` and `event_id` (UUIDs that stay the same for tokens refreshed from the same sign-in), `jti`, and `cognito:groups` (the user's groups, always an array) when the user has groups. A custom claim of the same name MUST NOT change any of them.

#### Scenario: ID token claims (Cognito)
- **GIVEN** the Cognito profile and `alice` with groups `admins` and `beta`
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token has `aud` `web`, `token_use` `id`, `cognito:username` `alice`, `cognito:groups` `["admins","beta"]`, and `origin_jti`, `event_id` and `jti` in UUID form

#### Scenario: User without groups
- **GIVEN** the Cognito profile and `bob` with no groups
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token has no `cognito:groups`

#### Scenario: Custom claim does not override (Cognito)
- **GIVEN** the Cognito profile and `alice` with custom claims `token_use` `access` and `cognito:username` `mallory`
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token's `token_use` is `id` and its `cognito:username` is `alice`

#### Scenario: Lineage kept through refresh
- **GIVEN** the Cognito profile and tokens from a code flow
- **WHEN** the client uses the refresh token at `/oauth2/token`
- **THEN** the new ID token's `origin_jti` and `event_id` equal the first ID token's, and its `jti` differs

### Requirement: Cognito access token claims
With the Cognito profile, a user's access token SHALL carry `token_use` `access`, `client_id` (the requesting client), `username`, `scope`, `version` `2`, `auth_time`, `origin_jti`, `event_id`, `jti`, and `cognito:groups` when the user has groups, and SHALL have no `aud`. Userinfo MUST refuse an ID token.

#### Scenario: Access token claims
- **GIVEN** the Cognito profile and `alice` with group `admins`
- **WHEN** `web` completes the code flow with `scope=openid email`
- **THEN** the access token has `client_id` `web`, `token_use` `access`, `username` `alice`, `cognito:groups` `["admins"]`, `scope` `openid email`, `version` `2`, the same `origin_jti` as the ID token, and no `aud`

#### Scenario: ID token at userinfo
- **GIVEN** the Cognito profile and an ID token from the code flow
- **WHEN** `/oauth2/userInfo` receives the ID token as a bearer token
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

### Requirement: Cognito app-only access token
With the Cognito profile, an access token issued without a user (client credentials) SHALL have `sub` and `client_id` equal to the client ID, `token_use` `access`, `version` `2` and `scope`, and SHALL have no `aud`, `username`, `cognito:groups` or `origin_jti`. A public client MUST still be refused.

#### Scenario: Client credentials token
- **GIVEN** the Cognito profile and a confidential client `worker` and an API client `orders` with API scope `read`
- **WHEN** `worker` requests a token at `/oauth2/token` with `grant_type=client_credentials` and `scope=orders/read`
- **THEN** the access token has `sub` `worker`, `client_id` `worker`, `token_use` `access`, `scope` `orders/read`, `version` `2`, and no `aud`, `username`, `cognito:groups` or `origin_jti`, and the response has no ID token or refresh token

#### Scenario: Public client refused
- **GIVEN** the Cognito profile and a public client `spa`
- **WHEN** `spa` requests a token with `grant_type=client_credentials`
- **THEN** the response is 400 `unauthorized_client`

### Requirement: UUID subject
With the Cognito profile, a user's `sub` SHALL be a UUID: the user ID in lower case when it is a UUID, otherwise a name-based UUID derived from the pool issuer and the user ID, the same on every start. Endpoints that read a user from a token SHALL map the UUID back, and MUST refuse a UUID that names no active user.

#### Scenario: UUID user ID kept
- **GIVEN** the Cognito profile and a user whose configured `id` is `A1B2C3D4-5678-90AB-CDEF-1234567890AB`
- **WHEN** the user completes the code flow
- **THEN** the ID token's and the access token's `sub` are `a1b2c3d4-5678-90ab-cdef-1234567890ab`

#### Scenario: Derived UUID
- **GIVEN** the Cognito profile and `alice` with ID `alice`
- **WHEN** `alice` completes the code flow twice, with a server restart in between
- **THEN** both ID tokens have the same `sub`, it is a UUID and not `alice`, and `/oauth2/userInfo` with either access token returns that `sub` and `username` `alice`

#### Scenario: Subject of a deleted user
- **GIVEN** the Cognito profile and an access token for a user who is then deleted
- **WHEN** `/oauth2/userInfo` receives the access token
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

### Requirement: Cognito scopes
With the Cognito profile, `scope=openid` alone SHALL give every user attribute in the ID token and userinfo, and the scopes `phone` and `aws.cognito.signin.user.admin` SHALL be accepted. An access token naming an API's scopes as `{api_client_id}/{name}` SHALL keep every requested scope string, OIDC scopes included. An API scope the API does not expose MUST be refused with `invalid_scope`.

#### Scenario: openid alone gives every attribute
- **GIVEN** the Cognito profile and `alice` with email `alice@example.com` and name `Alice`
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token has `email` `alice@example.com`, `email_verified` `true` and `name` `Alice`

#### Scenario: Narrower scopes
- **GIVEN** the Cognito profile and `alice` with an email and a name
- **WHEN** `web` completes the code flow with `scope=openid email`
- **THEN** the ID token has `email` and no `name`

#### Scenario: Resource-server scopes next to OIDC scopes
- **GIVEN** the Cognito profile and an API client `orders` with API scopes `read` and `write`
- **WHEN** `web` completes the code flow with `scope=openid email aws.cognito.signin.user.admin orders/read`
- **THEN** the access token's `scope` is `openid email aws.cognito.signin.user.admin orders/read`, its `client_id` is `web`, it has no `aud`, and an ID token is returned

#### Scenario: Unknown API scope
- **GIVEN** the Cognito profile and an API client `orders` with API scope `read`
- **WHEN** `web` asks `/oauth2/authorize` for `scope=openid orders/delete`
- **THEN** the client is redirected with `error=invalid_scope`

### Requirement: Cognito userinfo
With the Cognito profile, a userinfo response SHALL carry the UUID `sub`, `username`, the attributes the access token's scopes allow, and `email_verified` as the string `"true"` rather than a boolean. A request without a bearer token MUST be refused with 401.

#### Scenario: Userinfo shape
- **GIVEN** the Cognito profile and `alice` with an email
- **WHEN** `/oauth2/userInfo` receives an access token from a code flow with `scope=openid email`
- **THEN** the response is 200 with `username` `alice`, `email` `alice@example.com` and `email_verified` the string `"true"`

#### Scenario: No bearer token
- **GIVEN** the Cognito profile
- **WHEN** `/oauth2/userInfo` is requested without an `Authorization` header
- **THEN** the response is 401

### Requirement: Cognito logout parameters
With the Cognito profile, `/logout` SHALL accept Cognito's parameters when `post_logout_redirect_uri` is absent. With `client_id` and `logout_uri` it SHALL end the session and redirect to `logout_uri` unchanged, which MUST exactly match one of that client's post-logout redirect URIs. With `client_id`, `redirect_uri` and `response_type` and no `logout_uri`, it SHALL end the session and redirect to `/oauth2/authorize` with the request's parameters.

#### Scenario: Sign out to a sign-out URL
- **GIVEN** the Cognito profile, a signed-in `alice`, and client `web` with post-logout redirect URI `https://app.example/bye`
- **WHEN** the browser requests `/logout?client_id=web&logout_uri=https%3A%2F%2Fapp.example%2Fbye&state=s1`
- **THEN** the response redirects to exactly `https://app.example/bye`, and the session cookie no longer signs `alice` in

#### Scenario: Sign out and sign in again
- **GIVEN** the Cognito profile and a signed-in `alice`
- **WHEN** the browser requests `/logout?client_id=web&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code&scope=openid&state=s2`
- **THEN** the session is ended and the response redirects to `/oauth2/authorize` with `client_id=web`, `redirect_uri`, `response_type=code`, `scope=openid` and `state=s2`, which then shows the sign-in page

#### Scenario: Unregistered sign-out URL
- **GIVEN** the Cognito profile and client `web` without `https://evil.example/` among its post-logout redirect URIs
- **WHEN** the browser requests `/logout?client_id=web&logout_uri=https%3A%2F%2Fevil.example%2F`
- **THEN** the session is ended, the response is 400 and it does not redirect to `https://evil.example/`

#### Scenario: Sign-out URL without a client
- **GIVEN** the Cognito profile
- **WHEN** the browser requests `/logout?logout_uri=https%3A%2F%2Fapp.example%2Fbye`
- **THEN** the response is 400 and does not redirect

#### Scenario: Cognito parameters without the profile
- **GIVEN** no profile, and client `web` with post-logout redirect URI `https://app.example/bye`
- **WHEN** the browser requests `/logout?client_id=web&logout_uri=https%3A%2F%2Fapp.example%2Fbye`
- **THEN** the session is ended and the response does not redirect to `https://app.example/bye`

### Requirement: Refresh tokens do not rotate
With the Cognito profile, the refresh grant SHALL return a new ID token and access token without a refresh token, and the refresh token used SHALL stay valid until it expires or is revoked. A refresh token MUST still be refused for any client other than the one it was issued to.

#### Scenario: Refresh twice with one token
- **GIVEN** the Cognito profile and a refresh token `R` from a code flow for `web`
- **WHEN** `web` sends `grant_type=refresh_token` with `R` to `/oauth2/token` twice
- **THEN** both responses are 200 with an ID token and an access token and no `refresh_token`

#### Scenario: Refresh token of another client
- **GIVEN** the Cognito profile and a refresh token `R` issued to `web`
- **WHEN** client `other` sends `grant_type=refresh_token` with `R`
- **THEN** the response is 400 `invalid_grant`

### Requirement: Refresh token without offline_access
With the Cognito profile, the authorization code grant SHALL return a refresh token whatever the granted scope, since Cognito has no `offline_access`, and that refresh token SHALL work at the refresh grant. A response without a user, such as client credentials, MUST still have no refresh token.

#### Scenario: Code grant without offline_access
- **GIVEN** the Cognito profile and client `web`
- **WHEN** `web` completes the code flow at `/oauth2/token` with `scope=openid email`
- **THEN** the token response has a `refresh_token`, and a refresh grant with it is 200 with an ID token and an access token

#### Scenario: Client credentials without a refresh token
- **GIVEN** the Cognito profile and a confidential client `worker`
- **WHEN** `worker` requests a token with `grant_type=client_credentials` and `scope=offline_access`
- **THEN** the response is 200 and has no `refresh_token`

### Requirement: Cognito revocation answers
With the Cognito profile, `/oauth2/revoke` SHALL revoke a refresh token of the authenticated client and answer 200 with an empty body, and SHALL answer 200 for an unknown or already revoked token. It MUST answer 400 `unsupported_token_type` for an access or ID token signed by this server, and 401 `invalid_client` for failed client authentication.

#### Scenario: Revoke a refresh token
- **GIVEN** the Cognito profile and a refresh token `R` for `web`
- **WHEN** `web` posts `token=R` to `/oauth2/revoke` and then uses `R` in a refresh grant
- **THEN** the revocation is 200 with an empty body and the refresh grant is 400 `invalid_grant`

#### Scenario: Access token at the revocation endpoint
- **GIVEN** the Cognito profile and an access token for `web`
- **WHEN** `web` posts it as `token` to `/oauth2/revoke`
- **THEN** the response is 400 with `error` `unsupported_token_type`

#### Scenario: Wrong client secret
- **GIVEN** the Cognito profile
- **WHEN** `web` posts to `/oauth2/revoke` with a wrong secret in the `Authorization` header
- **THEN** the response is 401 with `error` `invalid_client`

### Requirement: Token exchange without an access-token audience
With the Cognito profile, the token exchange and on-behalf-of grants SHALL take a subject token's addressee from the API that its `scope` names, since its access tokens have no `aud`. A subject token whose scopes name another API, or no API, MUST be refused with `invalid_grant`.

#### Scenario: On-behalf-of under the profile
- **GIVEN** the Cognito profile, API client `orders` with API scope `read` and token exchange allowed, API client `stock` with API scope `read`, and an access token for `alice` from `web` with `scope=orders/read`
- **WHEN** `orders` exchanges that token for `scope=stock/read`
- **THEN** the response is 200 and the new access token has `client_id` `orders`, `scope` `stock/read`, `username` `alice` and no `aud`

#### Scenario: Subject token for another API
- **GIVEN** the same setup and an access token for `alice` from `web` with `scope=stock/read`
- **WHEN** `orders` exchanges that token
- **THEN** the response is 400 `invalid_grant`

### Requirement: Cognito faults
With the Cognito profile, the client fault `cognito_wrong_token_use` SHALL swap `token_use` (the ID token says `access`, the access token says `id`), and `wrong_audience` SHALL also make the access token's `client_id` the wrong value. Loading MUST fail naming the fault and the `cognito` profile when a client has `cognito_wrong_token_use` and the profile is not chosen.

#### Scenario: Wrong token use
- **GIVEN** the Cognito profile and client `web` with fault `cognito_wrong_token_use`
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token's `token_use` is `access`, the access token's `token_use` is `id`, and both still verify with the published keys

#### Scenario: Wrong audience under the profile
- **GIVEN** the Cognito profile and client `web` with fault `wrong_audience`
- **WHEN** `web` completes the code flow with `scope=openid`
- **THEN** the ID token's `aud` and the access token's `client_id` are `urn:idpify:wrong-audience`, and the access token still has no `aud`

#### Scenario: Profile fault without the profile (Cognito)
- **WHEN** a client in the configuration file has fault `cognito_wrong_token_use` and `emulate.profile` is `none` or `entra`
- **THEN** loading fails with a message naming `cognito_wrong_token_use` and `cognito`

#### Scenario: Stored profile fault after a profile switch
- **GIVEN** a stored client `web` with fault `cognito_wrong_token_use` and a server started without a profile
- **WHEN** `web` completes the code flow
- **THEN** the ID token has no `token_use`, and the admin client page shows the fault with a warning that it needs the `cognito` profile

### Requirement: The Cognito profile is shown to administrators
With the Cognito profile, the admin overview's "Emulation profile" row SHALL read "Amazon Cognito" in plain text, and the OpenID Connect card SHALL list the pool issuer and pool discovery URL, with no provider logos, colours or other branding. The startup log line SHALL carry `profile=cognito`. Non-administrators MUST NOT see the overview.

#### Scenario: Profile on the overview (Cognito)
- **GIVEN** the Cognito profile with pool `P`
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card has "Emulation profile" with "Amazon Cognito", and the OpenID Connect card lists `{issuer}/P` and `{issuer}/P/.well-known/openid-configuration`

#### Scenario: Profile in the startup log (Cognito)
- **GIVEN** the Cognito profile
- **WHEN** the binary starts
- **THEN** the "idpify listening" log line has `profile=cognito`

#### Scenario: Not an administrator (Cognito)
- **GIVEN** the Cognito profile and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: Grants and discovery as Cognito's
At `/oauth2/token`, a `grant_type` other than `authorization_code`, `refresh_token` and `client_credentials` MUST be answered 400 with the body `{"error":"unsupported_grant_type"}` and nothing else, as Cognito answers, and a DPoP proof SHALL be ignored. The pool discovery SHALL list no other grant types and no introspection, registration, PAR, device, CIBA or DPoP members.

#### Scenario: Grants Cognito lacks
- **GIVEN** the Cognito profile with the password grant, the device flow and CIBA on, and `orders` allowed to exchange
- **WHEN** `/oauth2/token` gets the password grant for `alice`, a device code poll, a CIBA poll, an RFC 8693 exchange and an on-behalf-of exchange
- **THEN** each answers 400 with exactly `{"error":"unsupported_grant_type"}`, and the password grant for `alice` at `/token` answers 200

#### Scenario: Grants Cognito has
- **GIVEN** the Cognito profile, client `web` and confidential client `worker`
- **WHEN** `web` redeems a code and refreshes at `/oauth2/token`, and `worker` uses `client_credentials` there
- **THEN** each answers 200

#### Scenario: Pool discovery leaves out what Cognito lacks
- **GIVEN** the Cognito profile with pool `P`, and registration, CIBA and the device flow on
- **WHEN** a client requests `/P/.well-known/openid-configuration`
- **THEN** `grant_types_supported` is `["authorization_code","refresh_token","client_credentials"]` and there is no `introspection_endpoint`, `registration_endpoint`, `pushed_authorization_request_endpoint`, `device_authorization_endpoint`, `backchannel_authentication_endpoint` or `dpop_signing_alg_values_supported`

### Requirement: Okta profile settings
The configuration SHALL accept `okta` as `emulate.profile`, with settings under `emulate.okta`: `authorization_server` (`default` when empty, letters and digits up to 64, or `org`), `audience` (default `api://default`, not allowed with `org`) and `groups_filter` (a regular expression, default `.*`). Loading MUST fail naming the setting for any other value.

#### Scenario: Default settings
- **GIVEN** `emulate.profile` is `okta` and `emulate.okta` is absent
- **WHEN** the configuration is loaded
- **THEN** loading succeeds with authorization server `default`, audience `api://default` and groups filter `.*`

#### Scenario: Custom authorization server
- **GIVEN** `emulate.profile` is `okta` and `emulate.okta.authorization_server` is `aus1a2b3c4d5e6f7g8h9`
- **WHEN** the configuration is loaded
- **THEN** loading succeeds and the authorization server ID is `aus1a2b3c4d5e6f7g8h9`

#### Scenario: Invalid authorization server ID
- **WHEN** `emulate.okta.authorization_server` is `my server`, `a/b`, `default/v1` or `{id}`
- **THEN** loading fails naming `emulate.okta.authorization_server`

#### Scenario: Audience with the org authorization server
- **WHEN** `emulate.okta.authorization_server` is `org` and `emulate.okta.audience` is `api://default`
- **THEN** loading fails naming `emulate.okta.audience` and `org`

#### Scenario: Invalid groups filter
- **WHEN** `emulate.okta.groups_filter` is `(`
- **THEN** loading fails naming `emulate.okta.groups_filter`

#### Scenario: Okta settings checked when not chosen
- **WHEN** `emulate.profile` is `none` and `emulate.okta.authorization_server` is `a/b`
- **THEN** loading fails naming `emulate.okta.authorization_server`

### Requirement: Okta issuer
With the Okta profile, the OIDC issuer SHALL be `{issuer}/oauth2/{authorization_server}`, or the configured issuer for `org`, on every token the server issues, and the server MUST refuse an access token or ID token hint with any other issuer.

#### Scenario: Default authorization server issuer
- **GIVEN** the Okta profile with default settings
- **WHEN** `alice` completes the code flow for client `web`
- **THEN** the ID token's and the access token's `iss` is `{issuer}/oauth2/default`

#### Scenario: Org authorization server issuer
- **GIVEN** the Okta profile with `authorization_server` `org`
- **WHEN** `alice` completes the code flow at `/oauth2/v1/authorize` and `/oauth2/v1/token`
- **THEN** the ID token's `iss` is the configured issuer

#### Scenario: Token with the configured issuer refused
- **GIVEN** the Okta profile with default settings
- **WHEN** `/oauth2/default/v1/introspect` receives, from an authenticated client, an access token signed by the server's current key whose `iss` is the configured issuer
- **THEN** the response is 200 with `active` `false`

### Requirement: Okta endpoint paths
With the Okta profile and authorization server `A`, the server SHALL serve `/oauth2/A/v1/` `authorize`, `token`, `userinfo`, `introspect`, `revoke`, `logout`, `keys`, `par` and, with the device flow on, `device/authorize`, plus discovery at `/oauth2/A/.well-known/openid-configuration`, `/oauth2/A/.well-known/oauth-authorization-server` and `/.well-known/oauth-authorization-server/oauth2/A`. For `org` the endpoints are under `/oauth2/v1/`. Other paths MUST be 404.

#### Scenario: Discovery at the Okta path
- **GIVEN** the Okta profile with default settings
- **WHEN** a client requests `/oauth2/default/.well-known/openid-configuration`
- **THEN** the response is 200 with `issuer` `{issuer}/oauth2/default`, `authorization_endpoint` `{issuer}/oauth2/default/v1/authorize`, `token_endpoint` `{issuer}/oauth2/default/v1/token`, `jwks_uri` `{issuer}/oauth2/default/v1/keys` and `end_session_endpoint` `{issuer}/oauth2/default/v1/logout`

#### Scenario: OAuth metadata at both Okta paths
- **GIVEN** the Okta profile with default settings
- **WHEN** a client requests `/.well-known/oauth-authorization-server/oauth2/default` and `/oauth2/default/.well-known/oauth-authorization-server`
- **THEN** both responses are 200 with `issuer` `{issuer}/oauth2/default` and `introspection_endpoint` `{issuer}/oauth2/default/v1/introspect`

#### Scenario: Code flow at the Okta paths
- **GIVEN** the Okta profile with default settings and public client `spa` using PKCE
- **WHEN** `alice` completes the code flow at `/oauth2/default/v1/authorize` and `/oauth2/default/v1/token`, and the client fetches `/oauth2/default/v1/keys` and calls `/oauth2/default/v1/userinfo` with the access token
- **THEN** the ID token verifies with a key from that JWKS and userinfo answers 200

#### Scenario: Device path only with the device flow
- **GIVEN** the Okta profile with default settings and the device flow off
- **WHEN** a client posts to `/oauth2/default/v1/device/authorize`
- **THEN** the response is 404, and with the device flow on it is 200 with a `device_code`

#### Scenario: Org authorization server paths
- **GIVEN** the Okta profile with `authorization_server` `org`
- **WHEN** a client requests `/oauth2/v1/keys`, `/oauth2/default/v1/keys` and `/.well-known/openid-configuration`
- **THEN** the first and the root discovery are 200, the root discovery's `issuer` is the configured issuer, and `/oauth2/default/v1/keys` is 404

#### Scenario: Look-alike and foreign paths
- **GIVEN** the Okta profile with default settings
- **WHEN** a client requests `/oauth2/other/v1/keys`, `/oauth2/default/v1/keys/extra`, `/oauth2/v1/keys` and `/oauth2/default/v2/keys`
- **THEN** each response is 404

#### Scenario: No Okta paths without the profile
- **GIVEN** `emulate.profile` is `none` and `emulate.okta` holds valid settings
- **WHEN** a client requests `/oauth2/default/.well-known/openid-configuration`
- **THEN** the response is 404

### Requirement: Okta user and org identifiers
With the Okta profile, each user SHALL have an Okta user ID: the IdPify user ID when it is `00u` followed by 17 letters and digits, otherwise `00u` and 17 letters and digits derived only from the IdPify user ID. The org SHALL have an ID `00o` and 17 letters and digits derived from the configured issuer. Both MUST stay the same across restarts.

#### Scenario: Derived user ID
- **GIVEN** the Okta profile and users `alice` and `bob`
- **WHEN** each completes the code flow, the server restarts, and `alice` completes it again
- **THEN** each ID token's `sub` matches `^00u[A-Za-z0-9]{17}$`, `alice`'s two values are equal, and `alice`'s differs from `bob`'s

#### Scenario: User ID already in Okta form
- **GIVEN** the Okta profile and a user with ID `00uixa271s6x7qt8I0h7`
- **WHEN** the user completes the code flow
- **THEN** the ID token's `sub` is `00uixa271s6x7qt8I0h7`

#### Scenario: Look-alike user ID is derived
- **GIVEN** the Okta profile and a user with ID `00uabc` or `00uixa271s6x7qt8I0h7x`
- **WHEN** the user completes the code flow
- **THEN** the ID token's `sub` is not the user ID and matches `^00u[A-Za-z0-9]{17}$`

### Requirement: Okta ID token and userinfo claims
With the Okta profile, ID tokens and userinfo SHALL use the Okta user ID as `sub`; ID tokens SHALL also carry `ver` 1, `idp` the org ID and a `jti` starting with `ID.`, and keep `aud` the client ID. A user's custom claim MUST NOT override these.

#### Scenario: ID token claims (Okta)
- **GIVEN** the Okta profile with default settings
- **WHEN** `alice` completes the code flow for `web` with `scope=openid profile email`
- **THEN** the ID token has `sub` `alice`'s Okta user ID, `ver` 1, `idp` the org ID, a `jti` starting with `ID.`, `aud` `web`, `preferred_username` `alice`'s username, and `amr` as without the profile

#### Scenario: Userinfo subject
- **GIVEN** the Okta profile and `alice`'s access token from `/oauth2/default/v1/token`
- **WHEN** the token is sent to `/oauth2/default/v1/userinfo`
- **THEN** the response is 200 with `sub` `alice`'s Okta user ID

#### Scenario: Custom claim does not override (Okta)
- **GIVEN** the Okta profile and `alice` with custom claims `sub` `x`, `ver` `9` and `idp` `x`
- **WHEN** `alice` completes the code flow
- **THEN** the ID token has `sub` `alice`'s Okta user ID, `ver` 1 and `idp` the org ID

### Requirement: Okta access token claims
With the Okta profile, access tokens SHALL be JWTs with `ver` 1, a `jti` starting with `AT.`, `aud` the configured audience (or the API's ID when a scope names an IdPify API), `cid` the client ID and `scp` a JSON array of the granted scopes. A user's token SHALL have `sub` the username and `uid` the Okta user ID; an app-only token SHALL have `sub` the client ID and no `uid`.

#### Scenario: User access token
- **GIVEN** the Okta profile with default settings
- **WHEN** `alice` completes the code flow for `web` with `scope=openid profile read:messages`
- **THEN** the access token has `iss` `{issuer}/oauth2/default`, `aud` `api://default`, `cid` `web`, `uid` `alice`'s Okta user ID, `sub` `alice`'s username, `ver` 1, a `jti` starting with `AT.` and `scp` `["openid","profile","read:messages"]`

#### Scenario: Configured audience
- **GIVEN** the Okta profile with `authorization_server` `aus1a2b3c4d5e6f7g8h9` and `audience` `https://api.example.test`
- **WHEN** a confidential client `svc` requests `client_credentials` at `/oauth2/aus1a2b3c4d5e6f7g8h9/v1/token` with `scope=read`
- **THEN** the access token has `aud` `https://api.example.test`, `sub` `svc`, `cid` `svc`, `scp` `["read"]` and no `uid`

#### Scenario: Org authorization server audience
- **GIVEN** the Okta profile with `authorization_server` `org`
- **WHEN** `alice` completes the code flow for `web`
- **THEN** the access token has `aud` the configured issuer and `iss` the configured issuer

#### Scenario: IdPify API scope keeps the API audience
- **GIVEN** the Okta profile and client `api-b` exposing `read`
- **WHEN** `web` completes the code flow with `scope=openid api://api-b/read`
- **THEN** the access token has `aud` `api-b` and `scp` `["read"]`

#### Scenario: Custom claim does not override access token claims
- **GIVEN** the Okta profile and `alice` with custom claims `scp` `admin` and `cid` `x`
- **WHEN** `alice` completes the code flow for `web` with `scope=openid`
- **THEN** the access token has `scp` `["openid"]` and `cid` `web`

### Requirement: Okta groups claim
With the Okta profile, a request with the `groups` scope SHALL get a `groups` claim in the ID token, the access token and userinfo, holding the user's groups whose whole name matches `groups_filter`, in the user's order. Without the `groups` scope, or with no matching group, the claim MUST be absent, also with the `profile` scope.

#### Scenario: Filtered groups
- **GIVEN** the Okta profile with `groups_filter` `app-.*` and `alice` in groups `app-admins`, `Everyone` and `xapp-users`
- **WHEN** `alice` completes the code flow with `scope=openid groups` and the client calls userinfo
- **THEN** the ID token, the access token and userinfo have `groups` `["app-admins"]`

#### Scenario: No groups scope
- **GIVEN** the Okta profile with default settings and `alice` in group `admins`
- **WHEN** `alice` completes the code flow with `scope=openid profile`
- **THEN** neither token nor userinfo has `groups`

#### Scenario: No matching group
- **GIVEN** the Okta profile with `groups_filter` `app-.*` and `alice` only in group `Everyone`
- **WHEN** `alice` completes the code flow with `scope=openid groups`
- **THEN** neither token has `groups`

### Requirement: Okta access tokens identify their user
With the Okta profile, userinfo, introspection and token exchange SHALL find the user of an access token by its `uid`, and introspection SHALL add `username`. An access token whose `uid` names no current user MUST be refused as for a deleted user.

#### Scenario: Introspection
- **GIVEN** the Okta profile and `alice`'s access token
- **WHEN** client `web` posts it to `/oauth2/default/v1/introspect`
- **THEN** the response is 200 with `active` `true`, `username` `alice`'s username, `uid` `alice`'s Okta user ID, `sub` `alice`'s username and `scope` the granted scopes as a string

#### Scenario: User deleted after the token was issued
- **GIVEN** the Okta profile and `alice`'s access token
- **WHEN** an administrator deletes `alice` and the token is sent to `/oauth2/default/v1/userinfo`
- **THEN** the response is 401 `invalid_token`

#### Scenario: Back-channel logout names the Okta user
- **GIVEN** the Okta profile and client `web` with a back-channel logout URI, and `alice` signed in to `web`
- **WHEN** `alice` signs out
- **THEN** the logout token's `sub` is `alice`'s Okta user ID and its `iss` is `{issuer}/oauth2/default`

### Requirement: Okta logout requires an ID token hint
With the Okta profile, the profile's logout path SHALL end the session and redirect to `post_logout_redirect_uri` with `state` when it is registered for the hint's client. Without an `id_token_hint`, or with one that is not a valid ID token of this server's issuer for the signed-in user, it MUST answer 400 and keep the session. The root `/logout` is unchanged.

#### Scenario: Logout with a valid hint
- **GIVEN** the Okta profile, `alice` signed in through `web`, and `https://app.test/out` registered as `web`'s post-logout redirect URI
- **WHEN** the browser requests `/oauth2/default/v1/logout` with `alice`'s ID token as `id_token_hint`, `post_logout_redirect_uri=https://app.test/out` and `state=s1`
- **THEN** the response redirects to `https://app.test/out?state=s1` and the session cookie no longer opens `/account`

#### Scenario: Logout without a hint
- **GIVEN** the Okta profile and `alice` signed in
- **WHEN** the browser requests `/oauth2/default/v1/logout` with `post_logout_redirect_uri` but no `id_token_hint`
- **THEN** the response is 400 naming `id_token_hint`, and `/account` still opens for `alice`

#### Scenario: Logout with a foreign or tampered hint
- **GIVEN** the Okta profile and `alice` signed in
- **WHEN** the browser requests `/oauth2/default/v1/logout` with an ID token hint whose signature fails, whose `iss` is the configured issuer, or whose `sub` is `bob`'s Okta user ID
- **THEN** each response is 400 and `/account` still opens for `alice`

#### Scenario: Root logout unchanged
- **GIVEN** the Okta profile and `alice` signed in
- **WHEN** the browser requests `/logout` without `id_token_hint`
- **THEN** the session ends as without the profile

### Requirement: Okta profile faults
A client SHALL accept the faults `okta_scp_string` (access-token `scp` as a space-separated string) and `okta_missing_groups` (ID token without `groups`; access token and userinfo keep them) only with the Okta profile; loading MUST fail naming the fault and `okta` otherwise. Under the profile, `wrong_audience` SHALL replace the Okta audience.

#### Scenario: scp as a string
- **GIVEN** the Okta profile and client `web` with fault `okta_scp_string`
- **WHEN** `alice` completes the code flow with `scope=openid profile`
- **THEN** the access token's `scp` is the string `openid profile`, its signature verifies, and every other claim is as without the fault

#### Scenario: Missing groups
- **GIVEN** the Okta profile, client `web` with fault `okta_missing_groups`, and `alice` in group `admins`
- **WHEN** `alice` completes the code flow with `scope=openid groups` and `web` calls userinfo
- **THEN** the ID token has no `groups`, while the access token and userinfo have `groups` `["admins"]`

#### Scenario: Wrong audience under Okta
- **GIVEN** the Okta profile and client `web` with fault `wrong_audience`
- **WHEN** `alice` completes the code flow
- **THEN** neither the access token's nor the ID token's `aud` is `api://default` or `web`, and both signatures verify

#### Scenario: Okta fault without the Okta profile
- **WHEN** a configured client has fault `okta_scp_string` and `emulate.profile` is `none` or `entra`
- **THEN** loading fails naming `okta_scp_string` and the profile `okta`

#### Scenario: Okta fault set in the admin form without the profile
- **GIVEN** no Okta profile
- **WHEN** an administrator saves client `web` with fault `okta_missing_groups`
- **THEN** the response is 400 naming the profile it needs, and the client is unchanged

### Requirement: SAML is unchanged by the Okta profile
With the Okta profile, SAML metadata, assertions and endpoints SHALL be exactly as without a profile: the entity ID stays the configured issuer and no attributes are added.

#### Scenario: SAML under the Okta profile
- **GIVEN** the Okta profile and a service provider `sp1`
- **WHEN** `alice` signs in to `sp1` and the metadata is requested
- **THEN** the metadata's `entityID` is the configured issuer and the assertion's attributes are the same as without a profile

#### Scenario: No Okta SAML paths
- **GIVEN** the Okta profile
- **WHEN** a client requests `/app/example/exk1a2b3c4d5e6f7g8h9/sso/saml`
- **THEN** the response is 404

### Requirement: The Okta profile on the admin overview
With the Okta profile, the admin overview SHALL show "Okta" as the emulation profile and list the Okta issuer and discovery URL, as plain text without Okta logos or colours.

#### Scenario: Okta on the overview
- **GIVEN** the Okta profile with default settings
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card's "Emulation profile" row shows "Okta", and the page lists `{issuer}/oauth2/default` and `{issuer}/oauth2/default/.well-known/openid-configuration`

#### Scenario: Not an administrator (Okta)
- **GIVEN** the Okta profile and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: Token exchange as Okta's
At the Okta token path, an on-behalf-of request (the JWT bearer grant with `requested_token_use`) MUST be answered 400 `invalid_grant`, as Okta has no on-behalf-of grant. RFC 8693 token exchange whose scope has `offline_access` or an OpenID Connect scope MUST be answered 400 `invalid_scope`, as Okta allows neither there. Okta discovery SHALL NOT list the JWT bearer grant. Other grants SHALL stay as at `/token`.

#### Scenario: On-behalf-of at the Okta path
- **GIVEN** the Okta profile with default settings, `api-a` allowed to exchange, and an access token for `alice` addressed to `api-a`
- **WHEN** `api-a` posts the on-behalf-of grant to `/oauth2/default/v1/token`, and the same request to `/token`
- **THEN** the first answers 400 `invalid_grant` and the second 200

#### Scenario: Exchange scope Okta refuses
- **GIVEN** the same clients and token, and `api-b` exposing `read`
- **WHEN** `api-a` sends RFC 8693 exchanges to `/oauth2/default/v1/token` with `scope=api://api-b/read offline_access`, with `scope=openid api://api-b/read`, and with `scope=api://api-b/read`
- **THEN** the first two answer 400 `invalid_scope` and the third 200 with an access token for `api-b`

#### Scenario: Okta discovery grants
- **GIVEN** the Okta profile with default settings and `api-a` allowed to exchange
- **WHEN** a client requests `/oauth2/default/.well-known/openid-configuration`
- **THEN** `grant_types_supported` contains `urn:ietf:params:oauth:grant-type:token-exchange` and not `urn:ietf:params:oauth:grant-type:jwt-bearer`

### Requirement: Auth0 profile settings
The configuration SHALL accept `auth0` as `emulate.profile`, with optional settings under `emulate.auth0`: `provider`, `default_audience`, `allowed_logout_urls`, `groups_claim`, `rbac`, `organizations` and `organization_names`. They SHALL be checked whether or not the profile is chosen. Loading MUST fail naming the setting for an invalid value, and MUST fail naming `issuer` when the profile is chosen and the issuer has a path.

#### Scenario: Profile with no settings
- **GIVEN** `emulate.profile` is `auth0` and there is no `emulate.auth0` block
- **WHEN** the configuration is loaded and root discovery is requested
- **THEN** loading succeeds and the discovery `issuer` is `https://idp.test/`

#### Scenario: Invalid settings
- **WHEN** `emulate.auth0.provider` is `Auth0` or `a|b`, `default_audience` names a client without `api_scopes`, an `allowed_logout_urls` entry is relative, `groups_claim` is `roles` or `https://auth0.com/roles`, an `rbac` key names no API client, an `rbac` permission is not one of that API's scopes, or an organization ID does not start with `org_`
- **THEN** loading fails with a message naming that setting

#### Scenario: Settings checked without the profile
- **WHEN** `emulate.profile` is `none` and `emulate.auth0.groups_claim` is `roles`
- **THEN** loading fails naming `emulate.auth0.groups_claim`

#### Scenario: Issuer with a path
- **WHEN** the profile is chosen and `issuer` is `https://idp.test/tenant`
- **THEN** loading fails with a message naming `issuer` and saying that Auth0 SDKs take a bare domain

### Requirement: Issuer with a trailing slash
Under the profile, the OIDC issuer SHALL be the configured issuer followed by `/`. Every token the server issues, from any endpoint or grant, SHALL carry it, and the server's own endpoints MUST refuse an access token or ID token hint whose `iss` is anything else, including the issuer without the slash.

#### Scenario: Code flow tokens
- **GIVEN** the profile
- **WHEN** `web` completes the code flow at `/authorize` and `/oauth/token` with `scope=openid`
- **THEN** the ID token's `iss` is `https://idp.test/`

#### Scenario: Issuer without the slash refused
- **GIVEN** the profile
- **WHEN** `/userinfo` receives an access token signed by the server's current key whose `iss` is `https://idp.test`
- **THEN** the response is 401 with `error` `invalid_token`

### Requirement: Auth0 paths and discovery
Under the profile, the server SHALL serve `/oauth/token`, `/oauth/revoke`, `/oauth/par`, `/.well-known/jwks.json`, `/v2/logout` and `/oidc/logout`, plus `/oauth/device/code` with the device flow, next to its own paths. Root discovery SHALL list the Auth0 paths. Without the profile, these paths MUST be 404 and discovery MUST be unchanged.

#### Scenario: Discovery under the profile
- **GIVEN** the profile and the device flow on
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `issuer` is `https://idp.test/`, `token_endpoint` is `https://idp.test/oauth/token`, `jwks_uri` is `https://idp.test/.well-known/jwks.json`, `revocation_endpoint` is `https://idp.test/oauth/revoke`, `end_session_endpoint` is `https://idp.test/oidc/logout` and `device_authorization_endpoint` is `https://idp.test/oauth/device/code`

#### Scenario: Key set at the Auth0 path
- **GIVEN** the profile
- **WHEN** `/.well-known/jwks.json` and `/jwks` are requested
- **THEN** both answer 200 with the same key set

#### Scenario: IdPify's own paths unchanged
- **GIVEN** the profile
- **WHEN** `web` exchanges a code at `/token` instead of `/oauth/token`
- **THEN** the response is 200 and the ID token's `iss` is `https://idp.test/`

#### Scenario: No Auth0 paths without the profile
- **GIVEN** `emulate.profile` is `none`
- **WHEN** `/oauth/token`, `/.well-known/jwks.json` and `/v2/logout` are requested
- **THEN** each answers 404, and discovery's `issuer` is `https://idp.test`

### Requirement: JSON request bodies at Auth0 paths
Under the profile, `/oauth/token`, `/oauth/revoke` and `/oauth/device/code` SHALL accept a body of type `application/json` holding one object whose values are strings, with the same meaning as the form fields of the same names; a `null` value SHALL count as a parameter left out, as SDKs send it for unset parameters. Any other JSON MUST be refused with 400 `invalid_request`. IdPify's own paths MUST keep accepting forms only, and answer a JSON body as they do without the profile.

#### Scenario: Client credentials in JSON
- **GIVEN** the profile
- **WHEN** `web` posts `{"grant_type":"client_credentials","client_id":"web","client_secret":"…","audience":"api"}` as JSON to `/oauth/token`
- **THEN** the response is 200 with an access token whose `aud` is `api`

#### Scenario: Null values in JSON
- **GIVEN** the profile
- **WHEN** `web` posts `{"grant_type":"client_credentials","client_id":"web","client_secret":"…","audience":"api","organization":null}` as JSON to `/oauth/token`
- **THEN** the response is 200, as without the `organization` member

#### Scenario: Malformed JSON
- **GIVEN** the profile
- **WHEN** `/oauth/token` receives JSON that is an array, has a number, boolean or object value, repeats a key or is cut off
- **THEN** the response is 400 with `error` `invalid_request`

#### Scenario: JSON at IdPify's own path
- **GIVEN** the profile
- **WHEN** the JSON body of "Client credentials in JSON" is posted to `/token`
- **THEN** the body is not read, as without the profile: no client is identified and the response is 401 with `error` `invalid_client`

### Requirement: CORS for registered origins
Under the profile, `/oauth/token`, `/oauth/revoke`, `/oauth/par` and `/oauth/device/code` SHALL answer cross-origin requests and preflights, and refuse origins, exactly as the token, revocation, pushed authorization request and device authorization endpoints do (the `cors` capability), and `/.well-known/jwks.json` exactly as the key set does. `/v2/logout` and `/oidc/logout` MUST answer no CORS, as IdPify's pages do. No answer MAY allow credentials.

#### Scenario: Preflight and token request from the app's origin
- **GIVEN** the profile
- **WHEN** an `OPTIONS` request to `/oauth/token` carries `Origin: https://app.test` and `Access-Control-Request-Method: POST`, and then `web`'s code exchange at `/oauth/token` carries the same origin
- **THEN** the preflight answers 204 with `Access-Control-Allow-Origin: https://app.test` and `POST` in `Access-Control-Allow-Methods`, the exchange answers 200 with the same `Access-Control-Allow-Origin`, and neither has `Access-Control-Allow-Credentials`

#### Scenario: Unknown origin
- **GIVEN** the profile
- **WHEN** `web`'s token request to `/oauth/token` carries `Origin: https://evil.test`
- **THEN** the response is 400 with `error` `invalid_request` and has no `Access-Control-Allow-Origin` header

#### Scenario: Key set at the Auth0 path from any origin
- **GIVEN** the profile
- **WHEN** `GET /.well-known/jwks.json` carries `Origin: https://anything.test`
- **THEN** the response is 200 with `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`

#### Scenario: No CORS on the logout paths
- **GIVEN** the profile
- **WHEN** requests with `Origin: https://app.test` go to `/v2/logout` and `/oidc/logout`
- **THEN** neither response has an `Access-Control-Allow-Origin` header

### Requirement: Provider-prefixed subjects
Under the profile, a user's `sub` SHALL be `{provider}|{user id}` (`provider` defaults to `auth0`) in every token, userinfo and back-channel logout token, and an app-only token's `sub` SHALL be `{client_id}@clients`. Where the server reads a `sub` back, it MUST find the user only from that exact form.

#### Scenario: User and app subjects
- **GIVEN** the profile with `provider` `google-oauth2` and user `alice` with ID `u-alice`
- **WHEN** `alice` signs in to `web` with `scope=openid`, and `web` separately gets a client-credentials token with `audience=api`
- **THEN** the ID token's `sub` is `google-oauth2|u-alice`, and the app-only token's `sub` is `web@clients`

#### Scenario: Userinfo maps the subject back
- **GIVEN** the profile
- **WHEN** `alice`'s access token from the code flow with `audience=api` and `scope=openid` is sent to `/userinfo`
- **THEN** the response is 200 with `sub` `auth0|u-alice`

#### Scenario: Wrong prefix finds no user
- **GIVEN** the profile with the default provider
- **WHEN** `/userinfo` receives an access token signed by the server's current key, with `aud` including `https://idp.test/userinfo`, whose `sub` is `u-alice` or `google-oauth2|u-alice`
- **THEN** the response is 401 with `error` `invalid_token`

### Requirement: The audience parameter selects the API
Under the profile, `audience` at `/authorize`, the token endpoint and `/oauth/device/code` SHALL name the API, which is a client with API scopes. The access token SHALL be a JWT whose `aud` is the API. It MUST be `[API, "{issuer}userinfo"]` when `openid` is granted. Its `scope` SHALL hold the granted OIDC scopes and the requested scopes that the API exposes. An `audience` naming no API MUST be refused with `access_denied`.

#### Scenario: Code flow with an audience
- **GIVEN** the profile
- **WHEN** `web` completes the code flow with `audience=api` and `scope=openid profile read:messages delete:everything`
- **THEN** the access token's `aud` is `["api","https://idp.test/userinfo"]`, its `scope` is `openid profile read:messages`, its `azp` is `web`, and the ID token's `aud` is `web`

#### Scenario: Audience without openid
- **GIVEN** the profile
- **WHEN** a confidential client gets a client-credentials token with `audience=api` and `scope=read:messages`
- **THEN** the access token's `aud` is the string `api` and its `scope` is `read:messages`

#### Scenario: Device flow and test API with an audience
- **GIVEN** the profile, the device flow on and a test API key
- **WHEN** a device authorization at `/oauth/device/code` names `audience=api` and is completed by `alice`, and `/test/token` is asked for `web`, `alice`, `scope` `openid` and `audience` `api`
- **THEN** both access tokens have `aud` `["api","https://idp.test/userinfo"]`

#### Scenario: Unknown audience at the authorization endpoint
- **GIVEN** the profile
- **WHEN** `web` sends `/authorize` with `audience=https://nothing.test/`
- **THEN** the browser is redirected to `https://app.test/callback` with `error` `access_denied` and `error_description` `Service not found: https://nothing.test/`, before any sign-in

#### Scenario: Unknown audience at the token endpoint
- **GIVEN** the profile
- **WHEN** a client-credentials request names `audience=web`, a client with no API scopes
- **THEN** the response is 403 with `error` `access_denied` and `error_description` `Service not found: web`

#### Scenario: Audience and an IdPify API scope together
- **GIVEN** the profile
- **WHEN** `/authorize` has `audience=api` and `scope=openid api://api/read:messages`
- **THEN** the browser is redirected with `error` `invalid_scope` naming both forms

### Requirement: Opaque access tokens without an audience
Under the profile, a user token request with no `audience`, no IdPify API scope and no `default_audience` SHALL return an opaque access token that is not a JWT. The token SHALL be accepted only by `/userinfo`, `/introspect` and `/revoke`, SHALL expire after the access-token lifetime, and SHALL be held in memory only. `/userinfo` MUST refuse a JWT access token whose `aud` lacks `{issuer}userinfo`.

#### Scenario: Opaque token for userinfo
- **GIVEN** the profile and no `default_audience`
- **WHEN** `alice` completes the code flow for `web` with `scope=openid email` and no `audience`, and sends the access token to `/userinfo`
- **THEN** the access token has no `.`, the ID token's `at_hash` matches it, and `/userinfo` answers 200 with `sub` `auth0|u-alice` and `alice`'s `email`

#### Scenario: Opaque token after reset and revocation
- **GIVEN** the profile and an opaque access token for `alice`
- **WHEN** `/test/reset` is called, or `web` revokes the token at `/oauth/revoke`, and the token is then sent to `/userinfo`
- **THEN** `/userinfo` answers 401 with `error` `invalid_token`

#### Scenario: API token without openid at userinfo
- **GIVEN** the profile
- **WHEN** an access token from the code flow with `audience=api` and `scope=read:messages` is sent to `/userinfo`
- **THEN** the response is 401 with `error` `invalid_token`

### Requirement: Default audience
Under the profile with `emulate.auth0.default_audience` set, a request that names no `audience` and no IdPify API scope SHALL be treated as naming the default audience, for every grant. An explicit `audience` SHALL take precedence.

#### Scenario: Default audience applied
- **GIVEN** the profile with `default_audience` `api`
- **WHEN** `web` completes the code flow with `scope=openid` and no `audience`
- **THEN** the access token is a JWT with `aud` `["api","https://idp.test/userinfo"]`

#### Scenario: Explicit audience wins
- **GIVEN** the profile with `default_audience` `api` and client `api2` exposing `read`
- **WHEN** a client-credentials request names `audience=api2`
- **THEN** the access token's `aud` is `api2`

### Requirement: Client credentials need an audience
Under the profile, a client-credentials request with no `audience`, no IdPify API scope and no `default_audience` MUST be refused with 403 `access_denied`. A request that names an API but no scopes SHALL get all of that API's scopes, and so SHALL a password-grant request that names no API scope.

#### Scenario: No audience
- **GIVEN** the profile without `default_audience`
- **WHEN** a confidential client requests `client_credentials` with no `audience` and no `scope`
- **THEN** the response is 403 with `error` `access_denied` and an `error_description` naming the `audience` parameter

#### Scenario: All scopes when none are requested
- **GIVEN** the profile
- **WHEN** a confidential client requests `client_credentials` with `audience=api` and no `scope`
- **THEN** the access token's `scope` is `read:messages write:messages` and its `gty` is `client-credentials`

### Requirement: Access token claims under the profile
Under the profile, every JWT access token SHALL carry `azp` (the requesting client). Tokens from the client-credentials, password and refresh-token grants SHALL also carry `gty` (`client-credentials`, `password` or `refresh_token`), and tokens from other grants MUST NOT. The API and the organization SHALL be kept on refresh.

#### Scenario: Refresh keeps the API and sets gty
- **GIVEN** the profile and a refresh token from `web`'s code flow with `audience=api` and `scope=openid offline_access read:messages`
- **WHEN** `web` refreshes it at `/oauth/token`
- **THEN** the new access token has `aud` `["api","https://idp.test/userinfo"]`, `scope` containing `read:messages`, and `gty` `refresh_token`, while the first access token had no `gty`

#### Scenario: Refresh grant saved before this change
- **GIVEN** the profile and a `sessions.json` refresh grant without an `audience` field
- **WHEN** the server starts and the grant is refreshed
- **THEN** the response is 200 with an opaque access token

### Requirement: Role-based permissions
Under the profile with `emulate.auth0.rbac` set for an API, a user's groups SHALL grant permissions as Auth0 roles do. A user token's `scope` SHALL keep only the requested API scopes that the user's groups grant. With `add_permissions`, the token SHALL carry `permissions`, listing every scope the groups grant for that API in the API's order. APIs without `rbac` MUST NOT be limited this way.

#### Scenario: Permissions from groups
- **GIVEN** the profile with `rbac` for `api` with `add_permissions` true and group `readers` granting `read:messages`, and `alice` in `readers`
- **WHEN** `alice` completes the code flow for `web` with `audience=api` and `scope=openid read:messages write:messages`
- **THEN** the access token's `scope` is `openid read:messages` and its `permissions` is `["read:messages"]`

#### Scenario: User without roles
- **GIVEN** the same `rbac` and user `bob` in no group
- **WHEN** `bob` completes the same flow
- **THEN** the access token's `scope` is `openid` and its `permissions` is `[]`

#### Scenario: Permissions not added
- **GIVEN** `rbac` for `api` with `add_permissions` false
- **WHEN** `alice` completes the same flow
- **THEN** the access token has no `permissions` claim and its `scope` is `openid read:messages`

### Requirement: Profile claims in ID tokens and userinfo
Under the profile, the `profile` scope SHALL add `nickname` (the username) and `updated_at` (the last sign-in, else the creation time, as an ISO 8601 UTC string) to the ID token and userinfo. `groups` MUST NOT be sent; with `groups_claim` set, the groups SHALL go under that name in ID tokens, JWT access tokens and userinfo. A custom claim named as an Auth0 restricted claim MUST be dropped.

#### Scenario: Profile claims
- **GIVEN** the profile with `groups_claim` `https://example.com/roles`, and `alice` in group `admins` with custom claims `https://example.com/tier` `gold` and `picture` `https://img.test/a.png`
- **WHEN** `alice` completes the code flow with `scope=openid profile`
- **THEN** the ID token has `nickname` `alice`, an `updated_at` string, `picture` `https://img.test/a.png`, `https://example.com/tier` `gold` and `https://example.com/roles` `["admins"]`, and has no `groups`

#### Scenario: Restricted custom claims dropped
- **GIVEN** the profile and `alice` with custom claims `roles` `["x"]` and `permissions` `["y"]`
- **WHEN** `alice` completes the code flow with `scope=openid profile` and `audience=api`
- **THEN** neither the ID token nor userinfo has `roles` or `permissions`, and the access token has no `roles`

#### Scenario: Groups without a groups claim
- **GIVEN** the profile without `groups_claim` and `alice` in group `admins`
- **WHEN** `alice` completes the code flow with `scope=openid profile groups`
- **THEN** neither the ID token nor userinfo has a claim holding `admins`

### Requirement: Organizations
Under the profile, `organization` at `/authorize` SHALL name a configured organization by ID, or also by name with `organization_names`. The signed-in user MUST be a member. The ID token and JWT access token SHALL carry `org_id`, plus `org_name` with `organization_names`. An unknown organization MUST be refused before sign-in, and a non-member after sign-in, without a code.

#### Scenario: Sign-in through an organization
- **GIVEN** the profile with `organization_names` true and organization `org_abc123` named `acme` with member `alice`
- **WHEN** `alice` completes the code flow with `organization=acme` and `audience=api`
- **THEN** the ID token and access token have `org_id` `org_abc123` and `org_name` `acme`

#### Scenario: Names not enabled
- **GIVEN** the same organization and `organization_names` false
- **WHEN** `/authorize` has `organization=acme`
- **THEN** the browser is redirected with `error` `invalid_request` naming the `organization` parameter

#### Scenario: Not a member
- **GIVEN** organization `org_abc123` without `bob`
- **WHEN** `bob` signs in after `/authorize` with `organization=org_abc123`
- **THEN** the browser is redirected to `https://app.test/callback` with `error` `access_denied` and no `code`

#### Scenario: No organization requested
- **GIVEN** the same organization
- **WHEN** `alice` completes the code flow without `organization`
- **THEN** the tokens have no `org_id`

### Requirement: Auth0 logout endpoint
Under the profile, `/v2/logout` SHALL end the session like `/logout`. With `client_id`, `returnTo` MUST be one of that client's post-logout redirect URIs, and without `returnTo` the browser SHALL go to the first of them. Without `client_id`, `returnTo` MUST be in `allowed_logout_urls`. A URL that is not allowed SHALL sign out with a 400 page and no redirect.

#### Scenario: Return to the app
- **GIVEN** the profile and a signed-in browser
- **WHEN** it requests `/v2/logout?client_id=web&returnTo=https%3A%2F%2Fapp.test%2F`
- **THEN** the session cookie is cleared and the response redirects to `https://app.test/`

#### Scenario: Client without returnTo
- **GIVEN** the profile and a signed-in browser
- **WHEN** it requests `/v2/logout?client_id=web`
- **THEN** the response redirects to `https://app.test/`

#### Scenario: Tenant-level URL
- **GIVEN** the profile with `allowed_logout_urls` `["https://portal.test/bye"]`
- **WHEN** a browser requests `/v2/logout?returnTo=https%3A%2F%2Fportal.test%2Fbye`
- **THEN** the response redirects to `https://portal.test/bye`

#### Scenario: URL not allowed
- **GIVEN** the profile and a signed-in browser
- **WHEN** it requests `/v2/logout?client_id=web&returnTo=https%3A%2F%2Fevil.test%2F`, or `/v2/logout?returnTo=https%3A%2F%2Fapp.test%2F` without `client_id` while `allowed_logout_urls` is empty
- **THEN** the session is ended and the response is 400 with no `Location` header

### Requirement: OIDC logout endpoint
Under the profile, `/oidc/logout` (GET or POST) SHALL behave as `/logout` with `post_logout_redirect_uri`, `id_token_hint`, `client_id` and `state`. A `client_id` that differs from the hint's `aud` MUST be refused with 400, leaving the session. With neither a hint nor `client_id`, the URI MUST be in `allowed_logout_urls`. `logout_hint` and `federated` SHALL be accepted.

#### Scenario: Logout with an ID token hint
- **GIVEN** the profile and `alice` signed in to `web` with ID token `T`
- **WHEN** the browser requests `/oidc/logout?id_token_hint=T&post_logout_redirect_uri=https%3A%2F%2Fapp.test%2F&state=s1`
- **THEN** the session is ended and the response redirects to `https://app.test/?state=s1`

#### Scenario: client_id disagrees with the hint
- **GIVEN** the profile, `alice` signed in, and an ID token `T` for `web`
- **WHEN** the browser requests `/oidc/logout?id_token_hint=T&client_id=other&post_logout_redirect_uri=https%3A%2F%2Fapp.test%2F`
- **THEN** the response is 400 naming `client_id`, and the session still works at `/account`

#### Scenario: Tenant-level URL without a client
- **GIVEN** the profile with empty `allowed_logout_urls`
- **WHEN** the browser requests `/oidc/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.test%2F`
- **THEN** the session is ended and the response is 400 with no `Location` header

### Requirement: Auth0 profile faults
The client fault setting SHALL accept `auth0_missing_audience`, `auth0_missing_permission` and `auth0_wrong_org`, only with the profile chosen; otherwise loading MUST fail naming the fault and the `auth0` profile.
- `auth0_missing_audience`: the access token is a JWT with `aud` `{issuer}userinfo` only.
- `auth0_missing_permission`: `scope` loses the API scopes and `permissions` is empty.
- `auth0_wrong_org`: `org_id` and `org_name` are another organization's.

#### Scenario: Missing audience
- **GIVEN** the profile and `web` with fault `auth0_missing_audience`
- **WHEN** `web` completes the code flow with `audience=api` and `scope=openid read:messages`
- **THEN** the access token is a JWT whose `aud` is `https://idp.test/userinfo`, and an API that requires the audience `api` refuses it

#### Scenario: Missing permission
- **GIVEN** the profile, `rbac` for `api` with `add_permissions`, `alice` granted `read:messages`, and `web` with fault `auth0_missing_permission`
- **WHEN** `alice` completes the code flow with `audience=api` and `scope=openid read:messages`
- **THEN** the access token's `scope` is `openid` and its `permissions` is `[]`

#### Scenario: Wrong organization
- **GIVEN** the profile with `organization_names` true, organization `org_abc123` named `acme` with member `alice`, and `web` with fault `auth0_wrong_org`
- **WHEN** `alice` completes the code flow with `organization=org_abc123`
- **THEN** the ID token's `org_id` is not `org_abc123` and starts with `org_`, and its `org_name` is not `acme`

#### Scenario: Profile fault without the profile (Auth0)
- **WHEN** a client in the configuration has fault `auth0_wrong_org` and `emulate.profile` is `none`
- **THEN** loading fails with a message naming `auth0_wrong_org` and the `auth0` profile

### Requirement: Existing faults under the profile
Under the profile, every existing client fault SHALL keep working. `wrong_audience` SHALL replace the access token's whole `aud`, array included, with the fault's audience. `expired` SHALL make an opaque access token expired when issued. Faults that only apply to JWTs SHALL apply to the ID token when the access token is opaque.

#### Scenario: Wrong audience replaces the array
- **GIVEN** the profile and `web` with fault `wrong_audience`
- **WHEN** `web` completes the code flow with `audience=api` and `scope=openid`
- **THEN** the access token's `aud` is the string `urn:idpify:wrong-audience`, as is the ID token's

#### Scenario: Expired opaque token
- **GIVEN** the profile and `web` with fault `expired`
- **WHEN** `web` completes the code flow with `scope=openid` and no audience, and sends the access token to `/userinfo`
- **THEN** `/userinfo` answers 401 with `error` `invalid_token` and the ID token's `exp` is in the past

#### Scenario: Bad signature with an opaque access token
- **GIVEN** the profile and `web` with fault `bad_signature`
- **WHEN** `web` completes the code flow with `scope=openid` and no audience
- **THEN** the ID token's signature does not verify with the published key, and `/userinfo` accepts the opaque access token

### Requirement: The Auth0 profile is shown to administrators
Under the profile, the admin overview SHALL show "Auth0" as the emulation profile and, in the OpenID Connect card, the domain, the issuer with its slash, the discovery URL and the default audience. It SHALL use plain text with no logos or provider colours. The startup log SHALL carry `profile=auth0`. Non-administrators MUST NOT see the overview.

#### Scenario: Overview rows (Auth0)
- **GIVEN** the profile with `default_audience` `api`
- **WHEN** an administrator opens `/admin`
- **THEN** the page shows `Auth0`, `idp.test`, `https://idp.test/`, `https://idp.test/.well-known/openid-configuration` and `api`

#### Scenario: Startup log
- **GIVEN** the profile
- **WHEN** the server starts
- **THEN** the "idpify listening" log line has `profile=auth0`

#### Scenario: Not an administrator (Auth0)
- **GIVEN** the profile and `alice`, who is not an administrator, signed in
- **WHEN** `alice` opens `/admin`
- **THEN** the response is 403

### Requirement: Web message response mode
Under the profile, an authorization request SHALL accept `response_mode=web_message` for every supported response type, and discovery SHALL list `web_message` in `response_modes_supported`. The response, success or error, SHALL be a 200 page that posts `{"type": "authorization_response", "response": {…}}`, holding the parameters (`state` and `iss` included) as strings, to the window that opened or framed it. Without the profile the mode MUST stay `invalid_request`.

#### Scenario: Code by web message
- **GIVEN** the profile and public client `spa` with redirect URI `https://app.test/callback` and `allowed_origins` `https://app.test`
- **WHEN** `alice` signs in after `/authorize` with `client_id=spa`, `response_type=code`, PKCE, `state=s1` and `response_mode=web_message`
- **THEN** the final response is a 200 page with no inline script that loads `/static/app.js` and holds the fields `code`, `state` `s1` and `iss` `https://idp.test/` for the web message, and that `code` is redeemable once at `/oauth/token` with the verifier

#### Scenario: Discovery lists the mode
- **GIVEN** the profile
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `response_modes_supported` contains `query`, `fragment`, `form_post` and `web_message`

#### Scenario: Without the profile (Auth0)
- **GIVEN** `emulate.profile` is `none` and client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `/authorize` gets a valid request for `spa` with `response_mode=web_message`, and discovery is requested
- **THEN** the browser is redirected to `https://app.test/callback` with `error=invalid_request` and no code, and `response_modes_supported` does not contain `web_message`

#### Scenario: Message posted in a browser
- **GIVEN** the profile, `spa` allowing origin `https://app.test`, a page on `https://app.test` that opens the request of "Code by web message" in a popup, and `alice` signed in
- **WHEN** the popup reaches the web-message page
- **THEN** the opener receives one message from IdPify's origin whose `data.type` is `authorization_response` and whose `data.response` has the `code` and `state` `s1`

### Requirement: Web message target origin
The page SHALL name as target origin exactly the origin of the request's redirect URI, never `*`, and only when the client lists that origin in `allowed_origins` or has `allow_any_origin`, as Auth0 requires it among the Allowed Web Origins; otherwise IdPify's 400 error page answers. A redirect URI that is not `http` or `https` MUST get `invalid_request` at it, by redirect. A message MUST NOT reach another origin.

#### Scenario: Target is the redirect URI's origin
- **GIVEN** the profile and client `spa` with redirect URIs `https://App.test:443/callback` and `http://localhost:5173/cb`, and `allowed_origins` `https://app.test` and `http://localhost:5173`
- **WHEN** `alice`, signed in, sends web-message requests with each redirect URI
- **THEN** the pages name the target origins `https://app.test` and `http://localhost:5173`

#### Scenario: Origin not among the allowed origins
- **GIVEN** the profile and client `spa` with redirect URI `https://app.test/callback` and no `allowed_origins`, and `alice` signed in
- **WHEN** `/authorize` gets a web-message request for `spa` with `prompt=none`
- **THEN** the response is IdPify's 400 error page naming the missing allowed origin, with `frame-ancestors 'none'` and `X-Frame-Options: DENY`, no code is issued, and no web-message page is served

#### Scenario: Custom-scheme redirect URI
- **GIVEN** the profile and client `native` with redirect URI `com.example.app:/cb`
- **WHEN** `/authorize` gets a request for `native` with that redirect URI and `response_mode=web_message`
- **THEN** the browser is redirected to `com.example.app:/cb` with `error=invalid_request`, and no web-message page is served

#### Scenario: Opener on another origin
- **GIVEN** the profile, client `spa` with redirect URI `https://app.test/callback` and `allowed_origins` `https://app.test`, and a page on `https://evil.test`
- **WHEN** the page on `https://evil.test` opens a web-message request for `spa` in a popup while `alice` is signed in
- **THEN** the page on `https://evil.test` receives no message

### Requirement: Silent authentication in a frame
Under the profile, the web-message page SHALL be the only response that may be framed: its `Content-Security-Policy` SHALL have `frame-ancestors` with exactly the target origin, and it SHALL have no `X-Frame-Options`. With `prompt=none` the request MUST be answered on that page, including `login_required`, `interaction_required` and `consent_required`. Errors with no known client or redirect URI MUST stay IdPify's unframable error page.

#### Scenario: Silent success
- **GIVEN** the profile, client `spa` with redirect URI `https://app.test/callback` and `allowed_origins` `https://app.test`, and a browser where `alice` is signed in
- **WHEN** the browser requests `/authorize` for `spa` with `prompt=none`, `response_mode=web_message`, `response_type=code`, PKCE and `state=s2`
- **THEN** the response is the web-message page with a redeemable `code` and `state` `s2`, its `Content-Security-Policy` has `frame-ancestors https://app.test` and still `script-src 'self'` and `style-src 'self'`, and it has no `X-Frame-Options`

#### Scenario: Silent errors
- **GIVEN** the profile and client `spa` with redirect URI `https://app.test/callback` and `allowed_origins` `https://app.test`
- **WHEN** a browser without a session, a browser with a single-factor session for a request with `acr_values=mfa`, and a browser with a session for `spa` set to ask for consent without stored consent each send `prompt=none` web-message requests with `state=s3`
- **THEN** each response is the web-message page with `error` `login_required`, `interaction_required` and `consent_required` respectively and `state` `s3`, no `code`, and no consent stored

#### Scenario: Other responses stay unframable
- **GIVEN** the profile and client `spa` with redirect URI `https://app.test/callback`
- **WHEN** a browser without a session sends a web-message request without `prompt`, and follows it to the sign-in page, and a web-message request names client `unknown`
- **THEN** the redirect, the sign-in page and the 400 error page each carry `frame-ancestors 'none'` and `X-Frame-Options: DENY`, and none is a web-message page

#### Scenario: Silent authentication in a hidden frame
- **GIVEN** the profile, `spa` allowing origin `https://app.test`, a page on `https://app.test` and `alice` signed in to IdPify in the same browser, IdPify and the page being on the same site
- **WHEN** the page loads the request of "Silent success" in a hidden iframe
- **THEN** the page receives one message from IdPify's origin with the `code` and `state` `s2`, and the browser reports no framing violation

### Requirement: Session cookie for cross-site silent authentication
Under the profile with an `https` issuer, the session cookie SHALL be `SameSite=None` and `Secure`, as Auth0's session cookie is, so a browser that allows third-party cookies sends it to a hidden frame on another site. With an `http` issuer it MUST stay `SameSite=Lax`, and the startup log and the admin overview SHALL say that silent authentication then works only between pages of the same site. Forms MUST still refuse a cross-site post without a valid CSRF token.

#### Scenario: Cookie over https
- **GIVEN** the profile and the issuer `https://idp.test/`
- **WHEN** `alice` completes a sign-in
- **THEN** the `idpify_session` cookie is `HttpOnly`, `Secure`, `SameSite=None` and path `/`, and the `idpify_flow` cookie is cleared

#### Scenario: Cookie and note over http
- **GIVEN** the profile and the issuer `http://localhost:8080/`
- **WHEN** the server starts, `alice` completes a sign-in, and an administrator opens `/admin`
- **THEN** a startup log line says cross-site silent authentication needs an `https` issuer, the session cookie is `SameSite=Lax` and not `Secure`, and the overview shows the session cookie as `SameSite=Lax` with the same note

#### Scenario: Silent authentication from another site
- **GIVEN** the profile over https, client `spa` with redirect URI `https://app.example/callback` and `allowed_origins` `https://app.example`, a page on `https://app.example`, and `alice` signed in to IdPify in the same Chromium browser with default cookie settings
- **WHEN** the page loads the request of "Silent success" for that redirect URI in a hidden iframe
- **THEN** the page receives one message from IdPify's origin with a `code` and the request's `state`

#### Scenario: Cross-site form post refused
- **GIVEN** the profile over https and `alice` signed in, so her browser sends the session cookie cross-site
- **WHEN** a page on another site posts the account page's password form to IdPify without the CSRF token
- **THEN** the response is 403 and nothing is changed

### Requirement: Grants and discovery as Auth0's
At `/oauth/token`, an on-behalf-of request and RFC 8693 token exchange with a `subject_token_type` under `urn:ietf:` MUST be answered 400 `invalid_request`, as Auth0 has no on-behalf-of and reserves `urn:ietf` for its own use. Root discovery SHALL list neither grant, nor `introspection_endpoint` (Auth0 has none) or `registration_endpoint` (Auth0's path is not served). Other grants SHALL stay as at `/token`.

#### Scenario: Exchange grants at the Auth0 path
- **GIVEN** the profile, `api-a` allowed to exchange and an access token for `alice` addressed to `api-a`
- **WHEN** `api-a` sends an RFC 8693 exchange with `subject_token_type` `urn:ietf:params:oauth:token-type:access_token` and an on-behalf-of request to `/oauth/token`, and the same RFC 8693 exchange to `/token`
- **THEN** the first two answer 400 `invalid_request` and the third 200

#### Scenario: Auth0 discovery leaves out what Auth0 lacks
- **GIVEN** the profile with registration and the device flow on and `api-a` allowed to exchange
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** it has `device_authorization_endpoint` and `pushed_authorization_request_endpoint`, `grant_types_supported` has neither exchange grant, and there is no `introspection_endpoint` or `registration_endpoint`

### Requirement: Role-based permissions for IdPify API scopes
Under the profile with `emulate.auth0.rbac` set for an API, a user token for that API named with IdPify's API scopes (`api://<api>/<name>` or `api://<api>/.default`) instead of `audience` MUST carry in its `scope` only the API scopes the user's groups grant, as with `audience`. APIs without `rbac` and tokens without a user MUST NOT be limited this way.

#### Scenario: API scope without a role
- **GIVEN** the profile with `rbac` for `api`, group `readers` granting `read:messages`, and `bob` in no group
- **WHEN** `bob` completes the code flow for `web` with `scope=openid api://api/.default` and no `audience`
- **THEN** the access token's `aud` names `api` and its `scope` names no scope of `api`

#### Scenario: API scope with a role
- **GIVEN** the same `rbac` and `alice` in `readers`
- **WHEN** `alice` completes the code flow for `web` with `scope=openid api://api/read:messages api://api/write:messages`
- **THEN** the access token's `scope` is `read:messages`

#### Scenario: API without rbac
- **GIVEN** the profile with `rbac` for `api` only, and an API `api2` exposing `read`
- **WHEN** `bob` completes the code flow for `web` with `scope=openid api://api2/.default`
- **THEN** the access token's `scope` is `read`

### Requirement: Google profile setting
The configuration SHALL accept `google` as `emulate.profile`, with the optional settings `emulate.google.issuer` (`provider`, the default when empty, or `local`) and `emulate.google.hosted_domains` (a list of domain names, stored in lower case). Loading MUST fail naming the setting for any other issuer value or for an entry that is empty, holds `@`, `*`, `/` or a space, or repeats another, whether or not the profile is chosen.

#### Scenario: Google profile chosen
- **GIVEN** `emulate.profile` is `google` and `emulate.google` is missing
- **WHEN** the configuration is loaded and `alice` completes the code flow with `scope=openid`
- **THEN** loading succeeds and the ID token's `iss` is `https://accounts.google.com`

#### Scenario: Hosted domains stored in lower case
- **GIVEN** `emulate.google.hosted_domains` is `["Example.COM"]`
- **WHEN** the configuration is loaded
- **THEN** the hosted domains are `["example.com"]`

#### Scenario: Invalid Google settings
- **WHEN** `emulate.google.issuer` is `google` or `Local`, or `emulate.google.hosted_domains` holds `""`, `@example.com`, `*.example.com` or `example.com` twice, with `emulate.profile` `google` or `none`
- **THEN** loading fails naming the setting

#### Scenario: Profile name in the accepted values (Google)
- **WHEN** `emulate.profile` is `Google`
- **THEN** loading fails with a message naming `emulate.profile` whose accepted values include `google` and `firebase`

### Requirement: Google issuer
With the Google profile, the OIDC issuer SHALL be `https://accounts.google.com`, or the configured issuer with `emulate.google.issuer` `local`, in every token the server issues, in discovery and in the `iss` authorization response parameter. The server's own endpoints MUST refuse an ID token hint or JWT with any other issuer. The SAML entity ID SHALL stay the configured issuer.

#### Scenario: Provider issuer
- **GIVEN** the Google profile and a test API key
- **WHEN** `/test/token` issues tokens for `alice` and `web` with `scope=openid`
- **THEN** the ID token's `iss` is `https://accounts.google.com` and `/saml/metadata` has `entityID` equal to the configured issuer

#### Scenario: Local issuer (Google)
- **GIVEN** the Google profile with `emulate.google.issuer` `local`
- **WHEN** `alice` completes the code flow with `scope=openid`
- **THEN** the ID token's `iss` and the root discovery `issuer` are the configured issuer

#### Scenario: ID token hint with another issuer
- **GIVEN** the Google profile, and an ID token for `alice` and `web` signed by the server's current key whose `iss` is the configured issuer
- **WHEN** it is sent as `id_token_hint` to `/logout` with a `post_logout_redirect_uri` registered for `web` and no `client_id`
- **THEN** the response is 400 and does not redirect to that URI

### Requirement: Google discovery
With the Google profile, root discovery SHALL report the profile's issuer, `authorization_endpoint` `{issuer}/o/oauth2/v2/auth`, `token_endpoint` `{issuer}/token`, `userinfo_endpoint` `{issuer}/v1/userinfo`, `revocation_endpoint` `{issuer}/revoke` and `jwks_uri` `{issuer}/oauth2/v3/certs`, where `{issuer}` is the configured issuer, and `claims_supported` SHALL include `given_name`, `family_name`, `picture` and `hd`. Without the profile none of these values appear.

#### Scenario: Discovery lists Google paths
- **GIVEN** the Google profile and `issuer` `http://127.0.0.1:9000`
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** the response is 200 with `issuer` `https://accounts.google.com`, `authorization_endpoint` `http://127.0.0.1:9000/o/oauth2/v2/auth` and `jwks_uri` `http://127.0.0.1:9000/oauth2/v3/certs`

#### Scenario: Discovery without the profile
- **GIVEN** no `emulate` block
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `authorization_endpoint` is `{issuer}/authorize` and `jwks_uri` is `{issuer}/jwks`

### Requirement: Google endpoint paths
With the Google profile, the server SHALL serve authorization at `/o/oauth2/v2/auth` and `/o/oauth2/auth`, userinfo at `/v1/userinfo` and `/oauth2/v3/userinfo`, the JWKS at `/oauth2/v3/certs`, and at `/oauth2/v1/certs` a JSON object mapping each published key ID to its PEM X.509 certificate. Without the profile these paths MUST be 404.

#### Scenario: Code flow through Google paths
- **GIVEN** the Google profile and a confidential client `web`
- **WHEN** `alice` signs in through `/o/oauth2/v2/auth`, `web` redeems the code at `/token` and calls `/v1/userinfo` with the access token
- **THEN** each step succeeds, and the ID token verifies with a key from `/oauth2/v3/certs`

#### Scenario: PEM certificate map
- **GIVEN** the Google profile after one key rotation
- **WHEN** `/oauth2/v1/certs` is requested
- **THEN** the response is 200 with one member per key in `/oauth2/v3/certs`, each a PEM certificate whose public key equals that JWK's

#### Scenario: Paths without the profile
- **GIVEN** no `emulate` block
- **WHEN** `/o/oauth2/v2/auth`, `/v1/userinfo`, `/oauth2/v3/certs`, `/oauth2/v1/certs` and `/tokeninfo` are requested
- **THEN** each response is 404

### Requirement: Opaque access tokens
With the Google profile, every access token the server issues SHALL be an opaque random string of at least 43 characters, not a JWT, remembered by the server until it expires or is revoked. Userinfo, introspection, token exchange and tokeninfo SHALL accept it while it is remembered and unexpired, and MUST refuse it otherwise. `/test/reset` SHALL forget every one.

#### Scenario: Opaque token accepted
- **GIVEN** the Google profile
- **WHEN** `web` gets tokens for `alice` with `scope=openid email` and calls `/v1/userinfo` and `/introspect` with the access token
- **THEN** the access token has no `.`, userinfo answers 200 with `alice`'s `email`, and introspection answers `active` `true` with `client_id` `web`

#### Scenario: Unknown or expired opaque token
- **GIVEN** the Google profile
- **WHEN** `/v1/userinfo` receives a random string of the same length, or a token issued to a client with the `expired` fault
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

#### Scenario: Tokens forgotten on reset
- **GIVEN** the Google profile, a test API key and an access token for `alice`
- **WHEN** `/test/reset` is called and the token is sent to `/v1/userinfo`
- **THEN** the response is 401

#### Scenario: Opaque token survives a restart with persisted sessions
- **GIVEN** the Google profile with `sessions.persist` and an access token for `alice`
- **WHEN** the server is closed and started again on the same data directory and the token is sent to `/v1/userinfo`
- **THEN** the response is 200

### Requirement: Token info endpoint
With the Google profile, `/tokeninfo` and `/oauth2/v3/tokeninfo` SHALL accept `access_token` or `id_token` by GET or POST, or without either an access token in an `Authorization: Bearer` header, and answer 200 with the token's details, every value a JSON string: for an access token `azp`, `aud`, `sub`, `scope`, `exp`, `expires_in`, and `email`, `email_verified` with the `email` scope; for an ID token its claims. An unknown, expired or badly signed token MUST get 400 with `error` `invalid_token`.

#### Scenario: Access token info
- **GIVEN** the Google profile and an access token for `alice` and `web` with `scope=openid email`
- **WHEN** `/tokeninfo?access_token=…` is requested
- **THEN** the response is 200 with `aud` `web`, `azp` `web`, `sub` equal to the ID token's `sub`, `scope` `openid email`, `email_verified` `"true"`, and `exp` and `expires_in` as strings of digits

#### Scenario: ID token info
- **GIVEN** the Google profile and an ID token for `alice` and `web`
- **WHEN** it is POSTed to `/oauth2/v3/tokeninfo` as `id_token`
- **THEN** the response is 200 with `iss` `https://accounts.google.com`, `aud` `web` and `iat` and `exp` as strings of digits

#### Scenario: Invalid token info
- **GIVEN** the Google profile
- **WHEN** `/tokeninfo` receives an unknown access token, an ID token from a client with the `bad_signature` or `expired` fault, or neither parameter
- **THEN** the response is 400 with `error` `invalid_token`, or `invalid_request` when neither parameter is given

#### Scenario: Access token info from a bearer header
- **GIVEN** the Google profile and an access token for `alice` and `web` with `scope=openid email`
- **WHEN** it is sent to `/tokeninfo` or `/oauth2/v3/tokeninfo` by GET or POST in an `Authorization: Bearer` header, without `access_token` or `id_token`
- **THEN** the response is the same 200 as for `?access_token=`; an ID token in the header gets 400 `invalid_token`, and an `access_token` parameter wins over the header

### Requirement: Google token revocation
With the Google profile, `/revoke` and `/o/oauth2/revoke` SHALL accept a `token` in the query or the form without client authentication, and answer 200 after revoking it. Revoking an access token SHALL also revoke the refresh token of the same grant. An unknown token MUST get 400 with `error` `invalid_token`. With client credentials, `/revoke` behaves as without the profile.

#### Scenario: Revoke an access token by query parameter
- **GIVEN** the Google profile and an access token and refresh token for `alice` and `web`
- **WHEN** a POST to `/revoke?token={access token}` without client authentication is made
- **THEN** the response is 200, `/v1/userinfo` refuses the access token with 401, and the refresh grant with the refresh token fails with `invalid_grant`

#### Scenario: Revoke a refresh token by form
- **GIVEN** the Google profile and a refresh token for `alice` and `web`
- **WHEN** a POST to `/o/oauth2/revoke` with form `token={refresh token}` is made
- **THEN** the response is 200 and the refresh grant with it fails with `invalid_grant`

#### Scenario: Unknown token
- **GIVEN** the Google profile
- **WHEN** a POST to `/revoke` with `token=unknown` and no client authentication is made
- **THEN** the response is 400 with `error` `invalid_token`

#### Scenario: Revocation needs client authentication without the profile
- **GIVEN** no `emulate` block and a refresh token for `web`
- **WHEN** a POST to `/revoke` with that token and no client authentication is made
- **THEN** the response is 401 and the refresh token still works

### Requirement: Google subject
With the Google profile, `sub` SHALL be the user ID when it is 1 to 21 ASCII digits, and otherwise a 21-digit string derived from the user ID that does not start with `0` and is the same on every start, in ID tokens, userinfo, tokeninfo, introspection and logout tokens. `login_hint` SHALL also match a user by this value or by email address. A `login_hint` matching no user MUST leave the username empty.

#### Scenario: Derived numeric subject
- **GIVEN** the Google profile and user `alice` with ID `alice`
- **WHEN** `alice` gets tokens twice, with a restart between them
- **THEN** both ID tokens and `/v1/userinfo` have the same `sub` of 21 digits not starting with `0`, and it is not `alice`

#### Scenario: Numeric user ID kept
- **GIVEN** the Google profile and a user with ID `109876543210987654321`
- **WHEN** the user gets an ID token
- **THEN** `sub` is `109876543210987654321`

#### Scenario: Login hint by sub or email
- **GIVEN** the Google profile and `alice` with email `alice@example.com` and Google `sub` `S`
- **WHEN** `/o/oauth2/v2/auth` is opened with `login_hint=S`, then with `login_hint=alice@example.com`, then with `login_hint=nobody@example.com`
- **THEN** the sign-in page's username field holds `alice`, then `alice`, then nothing

### Requirement: Google claims
With the Google profile, `email_verified` SHALL be the JSON boolean `true`; with the `profile` scope `given_name` and `family_name` SHALL come from the user's custom claims of those names, or else from the name split at its first space; `hd` SHALL be the user's email domain when it is listed in `emulate.google.hosted_domains`. A user whose domain is not listed MUST get no `hd` unless a custom claim sets one.

#### Scenario: Workspace user
- **GIVEN** the Google profile with `hosted_domains` `["example.com"]` and `alice` with email `Alice@Example.com` and name `Alice Liddell`
- **WHEN** `alice` gets tokens with `scope=openid email profile`
- **THEN** the ID token and userinfo have `hd` `example.com`, `email_verified` `true`, `given_name` `Alice` and `family_name` `Liddell`

#### Scenario: Consumer user
- **GIVEN** the Google profile with `hosted_domains` `["example.com"]` and `bob` with email `bob@gmail.test` and a one-word name `Bob`
- **WHEN** `bob` gets tokens with `scope=openid email profile`
- **THEN** the ID token has no `hd`, `given_name` `Bob` and no `family_name`

#### Scenario: No claims from the profile without it
- **GIVEN** no `emulate` block and `alice` as above
- **WHEN** `alice` gets tokens with `scope=openid email profile`
- **THEN** the ID token has no `hd`, `given_name` or `family_name`

### Requirement: Google refresh tokens
With the Google profile, the authorization code grant SHALL return a refresh token only when the authorization request had `access_type=offline`. A refresh grant SHALL return a new access token, and an ID token when `openid` is in scope, and no new refresh token, and the refresh token used SHALL stay valid. Other `access_type` values than `online` and `offline` MUST be refused with `invalid_request`.

#### Scenario: Offline access
- **GIVEN** the Google profile
- **WHEN** `web` runs the code flow for `alice` with `access_type=offline` and then uses the refresh token twice
- **THEN** the code exchange has a `refresh_token`, both refresh responses have an `access_token` and no `refresh_token`, and the second refresh succeeds

#### Scenario: Online access
- **GIVEN** the Google profile
- **WHEN** `web` runs the code flow for `alice` without `access_type`, or with `access_type=online`
- **THEN** the token response has no `refresh_token`

#### Scenario: Invalid access type
- **GIVEN** the Google profile
- **WHEN** the authorization request has `access_type=always`
- **THEN** the browser is redirected to the client's `redirect_uri` with `error` `invalid_request`

#### Scenario: Google parameters accepted
- **GIVEN** the Google profile
- **WHEN** the authorization request has `include_granted_scopes=true` and `hd=example.com`
- **THEN** the flow completes and the token response's `scope` is the requested scope

### Requirement: Google profile faults
A client SHALL accept the faults `google_wrong_hd` (`hd` is `wrong-hd.example`), `google_email_unverified` (`email_verified` is `false`), `google_issuer_without_scheme` (`iss` without `https://`) and `google_no_refresh_token` (no refresh token despite `access_type=offline`), in ID tokens, userinfo and tokeninfo where they apply. Loading and the admin form MUST refuse them, naming the fault and `google`, unless the Google profile is chosen.

#### Scenario: Wrong hosted domain
- **GIVEN** the Google profile and client `web` with fault `google_wrong_hd`
- **WHEN** `alice` gets tokens with `scope=openid email`
- **THEN** the ID token's `hd` is `wrong-hd.example` and its signature verifies

#### Scenario: Unverified email
- **GIVEN** the Google profile and client `web` with fault `google_email_unverified`
- **WHEN** `alice` gets tokens with `scope=openid email` and the access token is sent to `/tokeninfo`
- **THEN** the ID token has `email_verified` `false` and tokeninfo has `email_verified` `"false"`

#### Scenario: Issuer without scheme
- **GIVEN** the Google profile and client `web` with fault `google_issuer_without_scheme`
- **WHEN** `alice` gets tokens with `scope=openid`
- **THEN** the ID token's `iss` is `accounts.google.com`

#### Scenario: No refresh token
- **GIVEN** the Google profile and client `web` with fault `google_no_refresh_token`
- **WHEN** `web` runs the code flow with `access_type=offline`
- **THEN** the token response has no `refresh_token`

#### Scenario: Google fault without the profile
- **WHEN** a client in the configuration has fault `google_wrong_hd` and `emulate.profile` is `none` or `firebase`, or an administrator saves that fault on a client of such a server
- **THEN** loading fails, or the form answers 400, with a message naming `google_wrong_hd` and `google`

### Requirement: Google profile on the overview
With the Google profile, the admin overview SHALL show "Google" as the emulation profile and list the issuer, the discovery URL, the JWKS URL, the PEM certificate URL and the tokeninfo URL as plain text without logos or branding.

#### Scenario: Overview rows (Google)
- **GIVEN** the Google profile
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card shows "Emulation profile" "Google" and the OpenID Connect card lists `https://accounts.google.com` and `{issuer}/tokeninfo`

#### Scenario: Not an administrator (Google)
- **GIVEN** the Google profile and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: Grants and discovery as Google's
With the Google profile, `/token` is Google's token endpoint: client credentials, the password grant, CIBA, RFC 8693 token exchange and on-behalf-of MUST be answered 400 `unsupported_grant_type`, and a DPoP proof SHALL be ignored. Root discovery SHALL list as grant types only `authorization_code`, `refresh_token` and, with the device flow, the device code grant, and no introspection, registration, PAR, CIBA or DPoP members.

#### Scenario: Grants Google lacks
- **GIVEN** the Google profile with the password grant on, and confidential client `worker`
- **WHEN** `worker` sends `grant_type=client_credentials` and the password grant for `alice` to `/token`
- **THEN** both answer 400 `unsupported_grant_type` and no token is issued

#### Scenario: Grants Google has
- **GIVEN** the Google profile, the device flow on and client `web`
- **WHEN** `web` redeems a code and refreshes at `/token`, and a device code is approved and polled
- **THEN** each answers 200

#### Scenario: Google discovery leaves out what Google lacks
- **GIVEN** the Google profile with registration, CIBA and the device flow on
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `grant_types_supported` is `["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]` and there is no `introspection_endpoint`, `registration_endpoint`, `pushed_authorization_request_endpoint`, `backchannel_authentication_endpoint` or `dpop_signing_alg_values_supported`

### Requirement: Grant revocation is not undone by a refresh in flight
With the Google profile, revoking a token at `/revoke` or `/o/oauth2/revoke` MUST also revoke the opaque access token of a refresh of the same grant that is being answered at that moment.

#### Scenario: Refresh while the grant is revoked
- **GIVEN** the Google profile and a refresh token of `web` for `alice`
- **WHEN** `web` uses it at `/token`, and the refresh token is revoked at `/revoke` without client authentication after the refresh read the grant but before it stored the new access token
- **THEN** the refresh answers 200 with an access token, `/v1/userinfo` refuses that access token with 401, and the refresh token is refused with 400 `invalid_grant`

#### Scenario: Refresh after the grant was revoked
- **GIVEN** the Google profile and a refresh token of `web` for `alice` that was revoked at `/revoke`
- **WHEN** `web` uses it at `/token`
- **THEN** the response is 400 `invalid_grant`

### Requirement: Firebase profile setting
The configuration SHALL accept `firebase` as `emulate.profile`, with the settings `emulate.firebase.project_id` (required with the profile) and `emulate.firebase.issuer` (`provider`, the default when empty, or `local`). The project ID MUST be 6 to 30 characters of lower-case letters, digits and hyphens, start with a letter, not end with a hyphen, and not be one of IdPify's own path segments. Loading MUST fail naming the setting otherwise, whether or not the profile is chosen.

#### Scenario: Firebase profile chosen
- **GIVEN** `emulate.profile` is `firebase` and `emulate.firebase.project_id` is `demo-idpify`
- **WHEN** the configuration is loaded and `/test/token` issues tokens for `alice` and `web`
- **THEN** loading succeeds and the ID token's `iss` is `https://securetoken.google.com/demo-idpify`

#### Scenario: Missing project ID
- **WHEN** `emulate.profile` is `firebase` and `emulate.firebase.project_id` is missing or empty
- **THEN** loading fails naming `emulate.firebase.project_id`

#### Scenario: Malformed project ID
- **WHEN** `emulate.firebase.project_id` is `demo`, `Demo-idpify`, `1demo-idpify`, `demo-idpify-`, `demo_idpify`, `static` or `account`, with `emulate.profile` `firebase` or `none`
- **THEN** loading fails naming `emulate.firebase.project_id`

#### Scenario: Invalid issuer setting
- **WHEN** `emulate.firebase.issuer` is `firebase`
- **THEN** loading fails naming `emulate.firebase.issuer`

### Requirement: Firebase issuer and audience
With the Firebase profile, the OIDC issuer SHALL be `https://securetoken.google.com/{project_id}`, or `{issuer}/{project_id}` with `emulate.firebase.issuer` `local`, in every token the server issues, and every ID token's `aud` SHALL be the project ID, whichever client asked for it. Access tokens keep the client as audience. The server's own endpoints MUST refuse an access token with any other issuer.

#### Scenario: Project as audience
- **GIVEN** the Firebase profile with project `demo-idpify` and two clients `web` and `spa`
- **WHEN** `alice` completes the code flow with each client with `scope=openid`
- **THEN** both ID tokens have `aud` `demo-idpify` and `iss` `https://securetoken.google.com/demo-idpify`, and the access tokens have `aud` `web` and `spa`

#### Scenario: Local issuer (Firebase)
- **GIVEN** the Firebase profile with project `demo-idpify` and `emulate.firebase.issuer` `local`
- **WHEN** `/test/token` issues tokens for `alice` and `web`
- **THEN** the ID token's `iss` is `{issuer}/demo-idpify`

#### Scenario: Access token with another issuer
- **GIVEN** the Firebase profile with project `demo-idpify`
- **WHEN** `/userinfo` receives an access token signed by the server's current key whose `iss` is the configured issuer
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

#### Scenario: Wrong audience fault still applies
- **GIVEN** the Firebase profile and client `web` with fault `wrong_audience`
- **WHEN** `/test/token` issues tokens for `alice` and `web`
- **THEN** the ID token's `aud` is not `demo-idpify`

### Requirement: Firebase claims
With the Firebase profile, ID tokens SHALL carry `sub` and `user_id` equal to the user ID, `auth_time`, `email` and `email_verified` `true` when the user has an email, `name` when the user has one, whatever the scope, and a `firebase` object with `identities` (`{"email": [email]}`, or empty without an email), `sign_in_provider` `password`, and `sign_in_second_factor` `totp` after a TOTP sign-in. Members of a custom claim `firebase` MUST replace these defaults.

#### Scenario: Claims after a password sign-in
- **GIVEN** the Firebase profile and `alice` with ID `alice`, email `alice@example.com` and name `Alice Liddell`
- **WHEN** `/test/token` issues tokens for `alice` and `web` with `scope=openid`
- **THEN** the ID token has `sub` `alice`, `user_id` `alice`, `email` `alice@example.com`, `email_verified` `true`, `name` `Alice Liddell`, `firebase.identities.email` `["alice@example.com"]` and `firebase.sign_in_provider` `password`, and no `firebase.sign_in_second_factor`

#### Scenario: TOTP second factor
- **GIVEN** the Firebase profile and `alice` with TOTP enrolled
- **WHEN** `alice` signs in with password and TOTP in the code flow
- **THEN** the ID token's `firebase.sign_in_second_factor` is `totp`

#### Scenario: Custom firebase claim
- **GIVEN** the Firebase profile and `alice` with the custom claim `firebase` `{"sign_in_provider": "google.com", "identities": {"google.com": ["1234567890"]}}`
- **WHEN** `alice` gets an ID token
- **THEN** `firebase.sign_in_provider` is `google.com` and `firebase.identities` is `{"google.com": ["1234567890"]}`

#### Scenario: User without email
- **GIVEN** the Firebase profile and a user without an email address
- **WHEN** the user gets an ID token
- **THEN** it has no `email` or `email_verified` and `firebase.identities` is `{}`

### Requirement: Firebase key and discovery paths
With the Firebase profile, the server SHALL serve at `/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com` a JSON object mapping each published key ID to its PEM X.509 certificate, at `/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` the JWKS, and at `/{project_id}/.well-known/openid-configuration` a discovery document with the profile's issuer and that JWKS URL. Without the profile these paths MUST be 404.

#### Scenario: Keys verify the ID token
- **GIVEN** the Firebase profile with project `demo-idpify`
- **WHEN** an ID token for `alice` is checked against the key whose ID is its `kid` in the certificate map, and in the JWKS
- **THEN** both verify the signature

#### Scenario: Discovery for the project
- **GIVEN** the Firebase profile with project `demo-idpify`
- **WHEN** `/demo-idpify/.well-known/openid-configuration` is requested
- **THEN** the response is 200 with `issuer` `https://securetoken.google.com/demo-idpify` and `jwks_uri` `{issuer}/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com`

#### Scenario: Other project or no profile
- **GIVEN** the Firebase profile with project `demo-idpify`, and a second server without an `emulate` block
- **WHEN** `/other-project/.well-known/openid-configuration` is requested from the first, and the certificate map from the second
- **THEN** both responses are 404

### Requirement: Firebase tokens from IdPify's flows
With the Firebase profile, the test API, the code flow, the password grant and the refresh grant SHALL issue Firebase-shaped ID tokens. A refresh SHALL keep `auth_time` from the original sign-in. A sign-in that fails (wrong password, missing second factor, disabled user) MUST NOT yield a token.

#### Scenario: Refresh keeps auth_time
- **GIVEN** the Firebase profile and tokens for `alice` from the code flow
- **WHEN** `web` uses the refresh token a minute later
- **THEN** the new ID token has the same `auth_time` and `sub` as the first, a later `iat`, and `aud` the project ID

#### Scenario: Password grant
- **GIVEN** the Firebase profile with the password grant enabled for `web`
- **WHEN** `web` requests tokens for `alice` with her password, and then with a wrong password
- **THEN** the first response has an ID token with `firebase.sign_in_provider` `password`, and the second is 400 with `invalid_grant` and no token

### Requirement: Firebase profile fault
A client SHALL accept the fault `firebase_wrong_project`, which makes its ID tokens' `aud` and `iss` name the project `wrong-project-id` instead of the configured one, still signed by the server's key. Loading and the admin form MUST refuse it, naming the fault and `firebase`, unless the Firebase profile is chosen.

#### Scenario: Token from another project
- **GIVEN** the Firebase profile with project `demo-idpify` and client `web` with fault `firebase_wrong_project`
- **WHEN** `/test/token` issues tokens for `alice` and `web`
- **THEN** the ID token's `aud` is `wrong-project-id`, its `iss` is `https://securetoken.google.com/wrong-project-id`, and its signature verifies

#### Scenario: Firebase fault without the profile
- **WHEN** a client in the configuration has fault `firebase_wrong_project` and `emulate.profile` is `google`
- **THEN** loading fails with a message naming `firebase_wrong_project` and `firebase`

### Requirement: Firebase profile on the overview
With the Firebase profile, the admin overview SHALL show "Firebase Authentication" as the emulation profile and list the project ID, the issuer, the certificate map URL and the JWKS URL as plain text without logos or branding.

#### Scenario: Overview rows (Firebase)
- **GIVEN** the Firebase profile with project `demo-idpify`
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card shows "Emulation profile" "Firebase Authentication" and the OpenID Connect card lists `demo-idpify` and `https://securetoken.google.com/demo-idpify`

#### Scenario: Not an administrator (Firebase)
- **GIVEN** the Firebase profile and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: Identity Toolkit settings
The configuration SHALL accept the optional settings `emulate.firebase.toolkit_client`, naming a client in the configuration's `clients`, and `emulate.firebase.api_key`, one or more letters, digits, `-` or `_`. A client named there MUST NOT ask for consent. Loading MUST fail naming the setting otherwise, whether or not the Firebase profile is chosen.

#### Scenario: Toolkit settings accepted
- **GIVEN** `emulate.profile` is `firebase`, project `demo-idpify`, client `web` in `clients`, `emulate.firebase.toolkit_client` `web` and `emulate.firebase.api_key` `test-key`
- **WHEN** the configuration is loaded
- **THEN** loading succeeds

#### Scenario: Invalid toolkit settings
- **WHEN** `emulate.firebase.toolkit_client` names no client in `clients`, names a client that asks for consent, or `emulate.firebase.api_key` is `bad key`, with `emulate.profile` `firebase` or `none`
- **THEN** loading fails naming that setting

### Requirement: Identity Toolkit paths
With the Firebase profile and a toolkit client, the server SHALL answer `POST` at `/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword`, `…/v1/accounts:lookup`, `…/v1/accounts:signUp`, `…/v2/accounts/mfaSignIn:finalize` and `/securetoken.googleapis.com/v1/token`. Without the profile, or without a toolkit client, these paths MUST answer 404. A toolkit client deleted after loading MUST make them answer 400 `CONFIGURATION_NOT_FOUND`.

#### Scenario: Paths without a toolkit client
- **GIVEN** the Firebase profile with project `demo-idpify` and no `emulate.firebase.toolkit_client`, and a second server without an `emulate` block
- **WHEN** a valid sign-in is posted to `/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword` on each, and any body to `/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize`
- **THEN** all four answer 404

#### Scenario: Toolkit client deleted
- **GIVEN** the Firebase profile with toolkit client `web`, which an administrator then deletes
- **WHEN** a valid sign-in for `alice` is posted to the sign-in path
- **THEN** the response is 400 with `error.message` `CONFIGURATION_NOT_FOUND` and no token

### Requirement: Identity Toolkit API key
With `emulate.firebase.api_key` set, a toolkit request whose `key` query parameter is missing or different MUST be answered 400 with `error.message` `API key not valid. Please pass a valid API key.` and `error.status` `INVALID_ARGUMENT`, before its body is read. Without the setting, any `key`, or none, SHALL be accepted.

#### Scenario: Wrong or missing key
- **GIVEN** the Firebase profile with toolkit client `web` and `api_key` `test-key`
- **WHEN** `alice`'s correct email and password are posted to the sign-in path with `?key=other`, and again without `key`
- **THEN** both answer 400 with `error.message` `API key not valid. Please pass a valid API key.` and no `idToken`

#### Scenario: Any key without the setting
- **GIVEN** the Firebase profile with toolkit client `web` and no `api_key`
- **WHEN** `alice`'s correct email and password are posted to the sign-in path with `?key=anything`
- **THEN** the response is 200 with an `idToken`

### Requirement: Sign-in with email and password
The sign-in path SHALL take a JSON `email` (compared without case) and `password` of an enabled user and answer 200 with `idToken`, `refreshToken`, `expiresIn` (seconds, a string), `localId`, `email`, `displayName` and `registered` `true`. The ID token SHALL be issued to the toolkit client with `amr` `["pwd"]` and its fault applied. An unknown email or wrong password MUST give `INVALID_LOGIN_CREDENTIALS`, a disabled user `USER_DISABLED`.

#### Scenario: Sign-in
- **GIVEN** the Firebase profile with project `demo-idpify` and toolkit client `web`, and `alice` with email `alice@example.com` and name `Alice Liddell`
- **WHEN** `{"email":"Alice@Example.com","password":"<alice's password>","returnSecureToken":true}` is posted to the sign-in path
- **THEN** the response is 200 with `localId` `alice`, `email` `alice@example.com`, `displayName` `Alice Liddell`, `registered` `true`, a `refreshToken`, and an `idToken` with `aud` `demo-idpify`, `iss` `https://securetoken.google.com/demo-idpify`, `firebase.sign_in_provider` `password` and `amr` `["pwd"]`, signed by a key of the certificate map

#### Scenario: Wrong credentials
- **GIVEN** the Firebase profile with toolkit client `web`
- **WHEN** `alice`'s email is posted with a wrong password, an unknown email is posted, and a user without a password is posted with any password
- **THEN** each answers 400 with `error.message` `INVALID_LOGIN_CREDENTIALS` and no `idToken`

#### Scenario: Disabled user
- **GIVEN** the Firebase profile with toolkit client `web`, and `alice` disabled
- **WHEN** her correct email and password are posted to the sign-in path
- **THEN** the response is 400 with `error.message` `USER_DISABLED` and no `idToken`

#### Scenario: Toolkit client's fault applies
- **GIVEN** the Firebase profile with toolkit client `web` whose fault is `firebase_wrong_project`
- **WHEN** `alice` signs in at the sign-in path
- **THEN** the `idToken` has `aud` `wrong-project-id` and its signature verifies

#### Scenario: Tenant or malformed request
- **GIVEN** the Firebase profile with toolkit client `web`
- **WHEN** the sign-in path gets a body with `tenantId`, a body without `email`, and a body that is not a JSON object
- **THEN** they answer 400 with `error.message` `UNSUPPORTED_TENANT_OPERATION`, `INVALID_EMAIL` and `INVALID_ARGUMENT` respectively, and no token

### Requirement: Second factor at sign-in
A correct password for a sign-in that would need a second factor (as for the password grant) MUST NOT yield tokens. When the user has TOTP, the answer SHALL be 200 with `localId`, `email`, a `mfaPendingCredential` and `mfaInfo` holding one entry with a stable `mfaEnrollmentId`, `displayName`, `enrolledAt` (RFC 3339) when known and an empty `totpInfo`, and no `factorId`; otherwise 400 `OPERATION_NOT_ALLOWED` saying a second factor is needed.

#### Scenario: User with TOTP under an optional policy
- **GIVEN** the Firebase profile with toolkit client `web`, whose MFA is optional, and `alice` with TOTP enrolled
- **WHEN** her correct email and password are posted to the sign-in path twice
- **THEN** both responses are 200 with a `mfaPendingCredential`, `mfaInfo[0].totpInfo` equal to `{}`, the same `mfaInfo[0].mfaEnrollmentId` both times, an `enrolledAt` that parses as RFC 3339, no `factorId`, no `idToken` or `refreshToken`, and `alice`'s last sign-in time unchanged

#### Scenario: Second factor required without TOTP
- **GIVEN** the Firebase profile with toolkit client `web`, whose MFA is required, and `bob` without TOTP
- **WHEN** his correct email and password are posted to the sign-in path
- **THEN** the response is 400 with `error.message` starting `OPERATION_NOT_ALLOWED : ` and no token

### Requirement: Completing a TOTP second factor
The finalize path SHALL take a JSON `mfaPendingCredential` from the sign-in path, the `mfaEnrollmentId` of its `mfaInfo` and `totpVerificationInfo.verificationCode`, and answer 200 with only `idToken` and `refreshToken`. The ID token SHALL have `amr` `["pwd","otp","mfa"]` and `firebase.sign_in_second_factor` `totp`. A pending credential MUST complete at most one sign-in, within 10 minutes, and a TOTP code MUST NOT be accepted twice.

#### Scenario: Sign-in finished with TOTP
- **GIVEN** the Firebase profile with toolkit client `web`, `alice` with TOTP seed `JBSWY3DPEHPK3PXP`, and the `mfaPendingCredential` and `mfaInfo[0].mfaEnrollmentId` from her sign-in at the sign-in path
- **WHEN** they are posted to the finalize path with `totpVerificationInfo.verificationCode` the current code, and the `refreshToken` received is then posted to the Secure Token path
- **THEN** the finalize answer is 200 with exactly `idToken` and `refreshToken`; the ID token has `aud` `demo-idpify`, `amr` `["pwd","otp","mfa"]`, `firebase.sign_in_provider` `password`, `firebase.sign_in_second_factor` `totp` and `firebase.second_factor_identifier` the enrollment ID; `alice`'s last sign-in time is set; the refreshed ID token keeps `amr` and both second-factor claims

#### Scenario: Wrong or reused code
- **GIVEN** a pending credential from `alice`'s sign-in, and a code already accepted for `alice` in the current time step
- **WHEN** the finalize path gets a wrong code, then the already accepted code, then a code of the next time step, each with that pending credential
- **THEN** the first two answer 400 with `error.message` `INVALID_CODE` and no token, and the third answers 200 with an `idToken`

#### Scenario: Invalid pending credential
- **GIVEN** the Firebase profile with toolkit client `web` and `alice` with TOTP
- **WHEN** the finalize path gets a valid code with no `mfaPendingCredential`, with an unknown one, with one that already completed a sign-in, and with one issued 11 minutes earlier
- **THEN** they answer 400 with `error.message` `MISSING_MFA_PENDING_CREDENTIAL`, then `INVALID_MFA_PENDING_CREDENTIAL` for the other three, and no token

#### Scenario: Enrollment ID missing or wrong
- **GIVEN** a pending credential from `alice`'s sign-in
- **WHEN** the finalize path gets it with a valid code and no `mfaEnrollmentId`, and with the enrollment ID of `bob`'s TOTP
- **THEN** they answer 400 with `error.message` `MISSING_MFA_ENROLLMENT_ID` and `MFA_ENROLLMENT_NOT_FOUND` respectively, and the pending credential still completes a sign-in with the right ID

#### Scenario: User disabled before the second factor
- **GIVEN** a pending credential from `alice`'s sign-in, after which `alice` is disabled
- **WHEN** it is posted to the finalize path with a valid code
- **THEN** the response is 400 with `error.message` `USER_DISABLED` and no token

### Requirement: Account lookup
The lookup path SHALL take a JSON `idToken` issued by this server under the profile, verified with its published keys, issuer and project and unexpired, and answer 200 with `users` holding that user's `localId`, `email`, `emailVerified`, `displayName`, `providerUserInfo` (one `password` entry) and, when known, `createdAt` and `lastLoginAt`. Any other token MUST give `INVALID_ID_TOKEN`, a deleted user `USER_NOT_FOUND`, a disabled one `USER_DISABLED`.

#### Scenario: Lookup after sign-in
- **GIVEN** the Firebase profile with toolkit client `web`, and an `idToken` from `alice`'s sign-in at the sign-in path
- **WHEN** `{"idToken":"<that token>"}` is posted to the lookup path
- **THEN** the response is 200 with `users[0].localId` `alice`, `users[0].email` `alice@example.com`, `users[0].emailVerified` `true`, `users[0].providerUserInfo[0].providerId` `password` and a `lastLoginAt` no earlier than the sign-in

#### Scenario: Invalid ID tokens
- **GIVEN** the Firebase profile with toolkit client `web`
- **WHEN** the lookup path gets an ID token with a broken signature, an expired one, one from the `firebase_wrong_project` fault, an access token, and a garbage string
- **THEN** each answers 400 with `error.message` `INVALID_ID_TOKEN`

#### Scenario: User deleted or disabled
- **GIVEN** `idToken`s from sign-ins of `alice` and `bob`, after which `alice` is deleted and `bob` disabled
- **WHEN** each is posted to the lookup path
- **THEN** they answer 400 with `error.message` `USER_NOT_FOUND` and `USER_DISABLED` respectively

### Requirement: Secure Token refresh
The Secure Token path SHALL take `grant_type` `refresh_token` and a `refresh_token` from the sign-in path, as a form or JSON, and answer 200 with a new ID token in `id_token` and `access_token`, `expires_in`, `token_type` `Bearer`, the same `refresh_token`, `user_id` and `project_id`. The ID token SHALL keep `auth_time`. Other refresh tokens MUST give `INVALID_REFRESH_TOKEN`, and toolkit refresh tokens MUST NOT work at the token endpoint.

#### Scenario: Refresh
- **GIVEN** the Firebase profile with project `demo-idpify` and toolkit client `web`, and a `refreshToken` from `alice`'s sign-in a minute ago
- **WHEN** `grant_type=refresh_token&refresh_token=<it>` is posted as a form to the Secure Token path, and the same refresh token again as JSON
- **THEN** both answer 200 with `user_id` `alice`, `project_id` `demo-idpify`, `token_type` `Bearer`, `refresh_token` equal to the one sent, and an `id_token` equal to `access_token` with the first sign-in's `auth_time`, a later `iat` and `aud` `demo-idpify`

#### Scenario: Refresh refused
- **GIVEN** the Firebase profile with toolkit client `web`
- **WHEN** the Secure Token path gets an unknown refresh token, a refresh token issued at the token endpoint to `web`, no `refresh_token`, and `grant_type=authorization_code`
- **THEN** they answer 400 with `error.message` `INVALID_REFRESH_TOKEN`, `INVALID_REFRESH_TOKEN`, `MISSING_REFRESH_TOKEN` and `INVALID_GRANT_TYPE` respectively

#### Scenario: User disabled or deleted after sign-in
- **GIVEN** refresh tokens from sign-ins of `alice` and `bob`, after which `alice` is disabled and `bob` deleted
- **WHEN** each is posted to the Secure Token path
- **THEN** they answer 400 with `error.message` `USER_DISABLED` and `USER_NOT_FOUND` respectively

#### Scenario: Toolkit refresh token at the token endpoint
- **GIVEN** a `refreshToken` from `alice`'s sign-in at the sign-in path, with `web` a confidential client
- **WHEN** `web` posts it to `/token` with `grant_type=refresh_token` and its secret
- **THEN** the response is 400 `invalid_grant`, and the refresh token still works at the Secure Token path

### Requirement: Identity Toolkit error shape
Every toolkit error SHALL be JSON `{"error": {"code": <status>, "message": <message>, "errors": [{"message": <message>, "domain": "global", "reason": "invalid"}]}}`, where the message is a Firebase error code, optionally followed by ` : ` and a description. A request with another method than `POST` MUST be answered 405.

#### Scenario: Error body (Firebase)
- **GIVEN** the Firebase profile with toolkit client `web`
- **WHEN** `alice`'s email is posted to the sign-in path with a wrong password, and a `GET` is sent to the lookup path
- **THEN** the first answers 400 with JSON whose `error.code` is 400, `error.message` and `error.errors[0].message` are `INVALID_LOGIN_CREDENTIALS` and `error.errors[0].domain` is `global`; the second answers 405

### Requirement: Identity Toolkit from browser apps
The toolkit paths SHALL answer cross-origin requests and preflights from an allowed origin of the toolkit client with `Access-Control-Allow-Origin` set to it, the requested headers allowed in preflights, and never `Access-Control-Allow-Credentials`. A request whose `Origin` the toolkit client does not allow MUST be answered 403 without CORS headers before its body is read; one without `Origin` SHALL be processed as usual.

#### Scenario: Sign-in from the app's origin
- **GIVEN** the Firebase profile with toolkit client `spa`, whose redirect URI is `https://app.test/callback`
- **WHEN** `OPTIONS` on the sign-in path carries `Origin: https://app.test`, `Access-Control-Request-Method: POST` and `Access-Control-Request-Headers: content-type, x-client-version, x-firebase-gmpid`, and `alice` then signs in there with the same `Origin`
- **THEN** the preflight answers 204 and the sign-in 200, both with `Access-Control-Allow-Origin: https://app.test`; the preflight allows the three headers, and neither has `Access-Control-Allow-Credentials`

#### Scenario: Origin not allowed
- **GIVEN** the Firebase profile with toolkit client `spa`, whose redirect URI is `https://app.test/callback`
- **WHEN** `alice`'s correct email and password are posted to the sign-in path with `Origin: https://evil.test`, and the preflight is sent with that origin
- **THEN** both answer 403 with no `Access-Control-Allow-Origin`, the sign-in has no `idToken`, and `alice`'s last sign-in time is unchanged

### Requirement: Toolkit refresh tokens end with their user
A refresh token from the sign-in path of a user who was disabled or deleted MUST NOT work again at the Secure Token path when the user is enabled again: it SHALL answer 400 with `error.message` `TOKEN_EXPIRED`. While the user is disabled or deleted the answers `USER_DISABLED` and `USER_NOT_FOUND` stay.

#### Scenario: Disabled, then enabled again (Firebase)
- **GIVEN** the Firebase profile with toolkit client `web` and a `refreshToken` from `alice`'s sign-in
- **WHEN** an administrator disables `alice`, the refresh token is posted to the Secure Token path, `alice` is enabled again, and it is posted again
- **THEN** the first answer is 400 `USER_DISABLED` and the second 400 `TOKEN_EXPIRED`

#### Scenario: Another user's token keeps working
- **GIVEN** the Firebase profile with toolkit client `web` and `refreshToken`s from sign-ins of `alice` and `bob`
- **WHEN** an administrator disables and enables `alice`, and `bob`'s refresh token is posted to the Secure Token path
- **THEN** the response is 200

### Requirement: A finalize code is used once also under concurrency
The finalize path MUST accept a TOTP code only when recording its time period succeeds and that period is later than the last one recorded for the user at that moment, so two finalize requests with the same code at the same time SHALL NOT both complete a sign-in.

#### Scenario: Same code at the finalize path twice at once
- **GIVEN** the Firebase profile with toolkit client `web`, and two pending credentials from two sign-ins of `alice`, who has TOTP
- **WHEN** both are posted to the finalize path with the same current code, the second arriving after the first has checked the code but before it recorded it
- **THEN** exactly one answers 200 with an `idToken`, and the other answers 400 with `error.message` `INVALID_CODE` and no token

#### Scenario: Next code after a concurrent refusal
- **GIVEN** the pending credential refused in the previous scenario
- **WHEN** it is posted with the code of the next time step
- **THEN** the answer is 200 with an `idToken`

### Requirement: Entra groups overage at the token endpoint
With the Entra profile, an ID token from the token endpoint whose scope carries `groups` for a user with more than 200 groups SHALL leave out `groups` and SHALL carry `_claim_names` `{"groups": "src1"}` and `_claim_sources` `{"src1": {"endpoint": "https://graph.windows.net/<tenant ID>/users/<oid>/getMemberObjects"}}`, where `<oid>` is the token's `oid`. At or below 200 groups, and without the Entra profile, the full `groups` claim SHALL be sent.

#### Scenario: Token endpoint over the limit
- **GIVEN** the Entra profile with tenant ID `T` and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token has no `groups`, has `_claim_names` `{"groups":"src1"}`, and `_claim_sources.src1.endpoint` is `https://graph.windows.net/T/users/<alice's oid>/getMemberObjects`

#### Scenario: Token endpoint at the limit
- **GIVEN** the Entra profile and `alice` in 200 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token's `groups` has all 200 groups and there is no `_claim_names`

#### Scenario: Scope without groups has no pointer
- **GIVEN** the Entra profile and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid email`
- **THEN** the ID token has none of `groups`, `hasgroups`, `_claim_names` and `_claim_sources`

#### Scenario: No overage without the Entra profile
- **GIVEN** no emulation profile and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token's `groups` has all 201 groups

### Requirement: Entra groups overage at the authorization endpoint
With the Entra profile, an ID token returned by the authorization endpoint (implicit or hybrid response) whose scope carries `groups` for a user with more than 5 groups SHALL leave out `groups` and SHALL carry `hasgroups` `true`, and no `_claim_names` or `_claim_sources`. At or below 5 groups the full `groups` claim SHALL be sent.

#### Scenario: Authorization endpoint over its limit
- **GIVEN** the Entra profile and `alice` in 6 groups
- **WHEN** a client gets an ID token with `response_type=id_token` for scope `openid profile`
- **THEN** the ID token has `hasgroups` `true` and no `groups`, `_claim_names` or `_claim_sources`

#### Scenario: Authorization endpoint at its limit
- **GIVEN** the Entra profile and `alice` in 5 groups
- **WHEN** a client gets an ID token with `response_type=id_token`
- **THEN** the ID token has all 5 groups and no `hasgroups`

### Requirement: Entra groups overage in SAML
With the Entra profile, a SAML assertion for a user with more than 150 groups SHALL leave out the Entra groups attribute (`http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`) and SHALL carry `http://schemas.microsoft.com/claims/groups.link` with the value `https://graph.windows.net/<tenant ID>/users/<object ID>/getMemberObjects`. At or below 150 groups the groups attribute SHALL be sent as before and there SHALL be no `groups.link`.

#### Scenario: SAML over the limit
- **GIVEN** the Entra profile with tenant ID `T` and `alice` in 151 groups
- **WHEN** `alice` signs in to a service provider
- **THEN** the signed assertion has no `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and has `http://schemas.microsoft.com/claims/groups.link` `https://graph.windows.net/T/users/<alice's object ID>/getMemberObjects`

#### Scenario: SAML at the limit
- **GIVEN** the Entra profile and `alice` in 150 groups
- **WHEN** `alice` signs in to a service provider
- **THEN** the Entra groups attribute has 150 values and there is no `groups.link`

### Requirement: Entra groups overage fault
With the Entra profile, a client with the fault `entra_groups_overage` SHALL get the overage form of the ID token's groups for every user with at least one group whenever the scope carries `groups`: the `_claim_names`/`_claim_sources` pointer from the token endpoint and every other grant, `hasgroups` from the authorization endpoint. A user without groups SHALL get neither. Like the other profile faults, it SHALL be accepted only under the Entra profile.

#### Scenario: Overage forced for a small user
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `alice` in 2 groups
- **WHEN** `web` redeems a code for scope `openid profile`
- **THEN** the ID token has no `groups` and has `_claim_names` `{"groups":"src1"}` and the Graph endpoint for `alice`

#### Scenario: Fault at the authorization endpoint
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `alice` in 1 group
- **WHEN** `web` gets an ID token with `response_type=id_token` for scope `openid profile`
- **THEN** the ID token has `hasgroups` `true` and no `groups`

#### Scenario: Fault for a user without groups
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `bob` with no groups
- **WHEN** `web` redeems a code for scope `openid profile`
- **THEN** the ID token has none of `groups`, `hasgroups`, `_claim_names` and `_claim_sources`

#### Scenario: Fault refused without the Entra profile
- **GIVEN** a configuration file without the Entra profile and a client with fault `entra_groups_overage`
- **WHEN** the server starts
- **THEN** it refuses to start with an error naming the client and the fault

### Requirement: Google and Firebase clients use RS256
Under the Google and Firebase profiles, a client's ID token and access token algorithms SHALL be RS256 or unset, as Google signs with RS256 only. Every way of setting them (config file, admin form, registration, a stored client at startup) MUST refuse another, naming the client, the setting and the profile; the admin form and Google's discovery SHALL offer only RS256. Other profiles SHALL keep every enabled algorithm.

#### Scenario: Config file client with PS256 under Google
- **GIVEN** the Google profile, `signing.algorithms` `["PS256"]` and a client with `id_token_signed_response_alg` `PS256`
- **WHEN** the configuration is loaded
- **THEN** loading fails with an error naming the client, `id_token_signed_response_alg` and the Google profile

#### Scenario: Config file client with ES256 under Firebase
- **GIVEN** the Firebase profile, `signing.algorithms` `["ES256"]` and a client with `access_token_signed_response_alg` `ES256`
- **WHEN** the configuration is loaded
- **THEN** loading fails with an error naming the client, `access_token_signed_response_alg` and the Firebase profile

#### Scenario: Admin form under Google
- **GIVEN** the Google profile with PS256 enabled, and a signed-in admin
- **WHEN** the client form is shown, and then posted with ID token algorithm `PS256`
- **THEN** the form offers only RS256, and the post is refused with a message naming the Google profile and nothing is saved

#### Scenario: Registration under Firebase
- **GIVEN** the Firebase profile with ES256 enabled and dynamic registration on
- **WHEN** a client registers with `id_token_signed_response_alg` `ES256`
- **THEN** the answer is 400 `invalid_client_metadata` and no client is stored

#### Scenario: Stored client under Google
- **GIVEN** a stored client with ID token algorithm `PS256`, and a configuration with the Google profile and PS256 enabled
- **WHEN** the server starts
- **THEN** startup fails with an error naming the client, the setting and the Google profile

#### Scenario: Google discovery lists RS256 only
- **GIVEN** the Google profile with PS256 and ES256 enabled
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `id_token_signing_alg_values_supported` is `["RS256"]`

#### Scenario: Other profiles keep the algorithms
- **GIVEN** the Entra profile, PS256 enabled and a client with `id_token_signed_response_alg` `PS256`
- **WHEN** the configuration is loaded and the client gets an ID token
- **THEN** loading succeeds and the ID token's `alg` is `PS256`

### Requirement: Entra's lockout answer
Under the Entra profile a locked account SHALL be refused on the sign-in page with Entra's text, "Your account is temporarily locked to prevent unauthorized use. Try again later, and if you still have trouble, contact your admin.", and at the tenant token paths' password grant with 400 `invalid_grant` in Entra's error shape with `AADSTS50053`. The root `/token` keeps IdPify's answer.

#### Scenario: Entra's lockout
- **GIVEN** the Entra profile and a locked account
- **WHEN** the browser posts its correct password, and a client requests tokens for it with the password grant at the tenant token path
- **THEN** the page is 401 with Entra's lockout text, and the token answer is 400 `invalid_grant` with `error_codes` [50053]

### Requirement: Okta hides lockouts
Under the Okta profile a locked account SHALL be refused as for a wrong password, on the sign-in page and at the password grant, as Okta does when a password policy does not show lockout failures (its default).

#### Scenario: Okta hides the lockout
- **GIVEN** the Okta profile and a locked account
- **WHEN** the browser posts its correct password
- **THEN** the page is 401 with "Incorrect username or password."

### Requirement: Auth0's lockout answer
Under the Auth0 profile a locked account SHALL be refused on the sign-in page with "Your account has been blocked after multiple consecutive login attempts." and at the password grant with 429 `too_many_attempts` and that description.

#### Scenario: Auth0's lockout
- **GIVEN** the Auth0 profile and a locked account
- **WHEN** a client requests tokens for it with the password grant at `/oauth/token`
- **THEN** the answer is 429 with `error` `too_many_attempts` and `error_description` "Your account has been blocked after multiple consecutive login attempts."

### Requirement: A browser keeps several accounts under Entra and Google
Under the Entra and Google profiles, a browser that signs in as another user SHALL keep its earlier accounts signed in, up to 10 accounts. Without those profiles a sign-in as another user MUST replace the browser's session as before.

#### Scenario: Second account kept
- **GIVEN** the Entra profile and a browser signed in as alice
- **WHEN** the browser signs in as carol with `prompt=login` and then makes an authorization request with `login_hint=alice`
- **THEN** a code is issued for alice without a sign-in page

#### Scenario: No change without the profile
- **GIVEN** no profile and a browser signed in as alice and then as carol
- **WHEN** the browser makes an authorization request with `prompt=select_account`
- **THEN** a code is issued for carol without a picker page

### Requirement: The account picker
Under the Entra and Google profiles an authorization request SHALL show the account picker when it has `prompt=select_account` and the browser has an account, or when the browser has two or more accounts and the request names none of them with `login_hint` and has no `prompt=login`. A `login_hint` naming one of the browser's accounts SHALL pick it without the page. The page lists the accounts and "Use another account"; Entra's title is "Pick an account", Google's "Choose an account".

#### Scenario: Picker shown for several accounts
- **GIVEN** the Entra profile and a browser with accounts alice and carol
- **WHEN** the browser makes an authorization request without `login_hint`
- **THEN** the answer is 200 with "Pick an account" listing alice and carol and "Use another account", and no code is issued

#### Scenario: select_account shows the picker
- **GIVEN** the Google profile and a browser with one account
- **WHEN** the browser makes an authorization request with `prompt=select_account`
- **THEN** the answer is 200 with "Choose an account" listing that account

#### Scenario: login_hint picks an account
- **GIVEN** the Entra profile and a browser with accounts alice and carol, carol active
- **WHEN** the browser makes an authorization request with `login_hint` set to alice's email address in capitals
- **THEN** a code is issued for alice without a page

### Requirement: Picking an account
Posting the picker with the request's pick token and one of the browser's accounts SHALL make that account active and continue the request with the usual sign-in, step-up and consent rules; "Use another account" SHALL start a sign-in. A post without the request's pick token, or naming an account that is not one of the browser's, MUST be refused with 400 and change nothing.

#### Scenario: Account picked
- **GIVEN** the picker shown for alice and carol, carol active
- **WHEN** the browser picks alice
- **THEN** the browser is redirected to the client with a code whose tokens have alice's `sub`, and a later request with `prompt=none` and `login_hint` for alice also gets a code

#### Scenario: Use another account
- **GIVEN** the picker shown for alice and carol
- **WHEN** the browser picks "Use another account" and signs in as dave
- **THEN** a code is issued for dave, and the browser now has three accounts

#### Scenario: Pick without its token
- **GIVEN** the picker shown
- **WHEN** the browser posts a pick with a wrong token
- **THEN** the answer is 400, no code is issued and the active account is unchanged

#### Scenario: Pick of another browser's account
- **GIVEN** the picker shown in one browser and another browser signed in as bob
- **WHEN** the first browser posts a pick naming bob's session handle
- **THEN** the answer is 400 and no code is issued

#### Scenario: prompt=none needs a selection
- **GIVEN** the Entra profile and a browser with accounts alice and carol
- **WHEN** the browser makes an authorization request with `prompt=none` and no `login_hint`
- **THEN** the browser is redirected to the client with `error=account_selection_required`

### Requirement: Sign-out with several accounts
Under the Entra and Google profiles a sign-out SHALL end the account the `id_token_hint` or `logout_hint` names when it is one of the browser's accounts, else the active one (under Entra, with two or more accounts, the one picked on the sign-out picker), and keep the browser's other accounts signed in; when the active account ends, another becomes active.

#### Scenario: Sign-out ends the hinted account
- **GIVEN** the Entra profile and a browser with accounts alice and carol, carol active, and an ID token of alice
- **WHEN** the browser signs out with that ID token as `id_token_hint`
- **THEN** alice's session has ended, carol's has not, and an authorization request gets a code for carol without a page

#### Scenario: Sign-out of the active account
- **GIVEN** the Google profile and a browser with accounts alice and carol, carol active
- **WHEN** the browser signs out without a hint
- **THEN** carol's session has ended and an authorization request gets a code for alice without a page

### Requirement: Entra asks which account to sign out of
Under the Entra profile a sign-out in a browser with two or more accounts, whose `id_token_hint` or `logout_hint` names none of them, SHALL show "Pick an account" asking which account to sign out of. Picking one SHALL sign out that account and continue the sign-out to where it was going. A pick without the page's token, or naming an account that is not one of the browser's, MUST be refused with 400.

#### Scenario: Sign-out picker shown
- **GIVEN** the Entra profile and a browser with accounts alice and carol
- **WHEN** the browser signs out without a hint
- **THEN** the answer is 200 with "Which account do you want to sign out of?" listing alice and carol, and both sessions are still live

#### Scenario: Account picked to sign out
- **GIVEN** the sign-out picker shown for a sign-out with a registered `post_logout_redirect_uri`
- **WHEN** the browser picks alice
- **THEN** alice's session has ended, carol's has not, and the browser is sent on to the `post_logout_redirect_uri`

#### Scenario: Sign-out pick with a wrong token
- **GIVEN** the sign-out picker shown
- **WHEN** the browser posts a pick with a wrong token
- **THEN** the answer is 400 and both sessions are still live

#### Scenario: Sign-out pick of another browser's account
- **GIVEN** the sign-out picker shown and another browser signed in as dave
- **WHEN** the first browser posts a pick naming dave's session handle
- **THEN** the answer is 400 and dave's session is still live

#### Scenario: One account signs out without a page
- **GIVEN** the Entra profile and a browser with one account
- **WHEN** the browser signs out without a hint
- **THEN** that session has ended without a picker page

### Requirement: logout_hint names the account to sign out
Under the Entra and Google profiles a `logout_hint` naming one of the browser's accounts by username or email address SHALL sign that account out without a page.

#### Scenario: logout_hint names the account
- **GIVEN** the Entra profile and a browser with accounts alice and carol
- **WHEN** the browser signs out with `logout_hint` set to alice's email address
- **THEN** alice's session has ended without a page and carol's has not

### Requirement: Entra keeps signed-out accounts on the picker
Under the Entra profile an account signed out in a browser SHALL stay on that browser's account picker marked "Signed out"; picking it SHALL open the sign-in page with its username filled in, and nothing is signed in until the password is given. Signed-out accounts SHALL make the picker show when the browser has no signed-in account, but MUST NOT count for `prompt=none`, which answers `login_required`. Signing in as that user removes the mark.

#### Scenario: Signed-out account on the picker
- **GIVEN** the Entra profile and a browser that signed in as alice and signed out
- **WHEN** the browser makes an authorization request
- **THEN** the answer is the picker listing alice marked "Signed out", and no code is issued

#### Scenario: Picking a signed-out account
- **GIVEN** the picker showing alice signed out
- **WHEN** the browser picks alice and then gives her password
- **THEN** the sign-in page had alice's username filled in, a code is issued for alice, and the picker no longer marks her signed out

#### Scenario: Signed-out accounts need a sign-in for prompt=none
- **GIVEN** the Entra profile and a browser whose only account was signed out
- **WHEN** the browser makes an authorization request with `prompt=none`
- **THEN** the browser is redirected to the client with `error=login_required`

### Requirement: Google's hd limits the chooser
Under the Google profile an authorization request with `hd` SHALL consider only the browser's accounts whose `hd` claim is that domain, or with `hd=*` any account with a hosted domain, for the chooser and for `login_hint`; with none of them the sign-in page SHALL open.

#### Scenario: hd limits the chooser
- **GIVEN** the Google profile with hosted domain x.test and a browser with accounts alice (x.test) and erin (gmail.test)
- **WHEN** the browser makes an authorization request with `prompt=select_account` and `hd=x.test`
- **THEN** the chooser lists alice and not erin

#### Scenario: hd with no matching account
- **GIVEN** the Google profile with hosted domain x.test and a browser with only erin (gmail.test)
- **WHEN** the browser makes an authorization request with `hd=x.test`
- **THEN** the sign-in page opens and no code is issued

### Requirement: Google's v2 userinfo
With the Google profile, `/oauth2/v2/userinfo` and `/userinfo/v2/me` SHALL accept the same access tokens as `/v1/userinfo` and answer 200 with Google's v2 fields: `id` (the `sub`), with the `email` scope `email` and `verified_email`, with the `profile` scope `name`, `given_name`, `family_name`, `picture` and `locale` where the user has them, and `hd` for a hosted-domain user; never `sub` or `email_verified`. A token userinfo refuses MUST get the same 401.

#### Scenario: Google v2 userinfo
- **GIVEN** the Google profile and an access token for alice with scope `openid email profile`
- **WHEN** it is sent to `/oauth2/v2/userinfo` and to `/userinfo/v2/me`
- **THEN** both answer 200 with `id` equal to the ID token's `sub`, `email` `alice@x.test`, `verified_email` `true` and `name` `Alice`, and without `sub` or `email_verified`

#### Scenario: v2 userinfo without the email scope
- **GIVEN** the Google profile and an access token for alice with scope `openid profile`
- **WHEN** it is sent to `/oauth2/v2/userinfo`
- **THEN** the answer has `id` and `name` and no `email` or `verified_email`

#### Scenario: v2 userinfo with a bad token
- **GIVEN** the Google profile
- **WHEN** `/oauth2/v2/userinfo` receives a random token
- **THEN** the response is 401 with `WWW-Authenticate` naming `invalid_token`

### Requirement: Auth0's opaque access tokens are persisted
Under the Auth0 profile with `sessions.persist`, opaque access tokens SHALL be saved with the sessions and accepted after a restart.

#### Scenario: Auth0 opaque token survives a restart
- **GIVEN** the Auth0 profile with `sessions.persist` and an opaque access token for alice (no audience)
- **WHEN** the server is closed and started again on the same data directory and the token is sent to `/userinfo`
- **THEN** the response is 200

### Requirement: Auth0 access token profiles
Under the Auth0 profile, `emulate.auth0.access_token_profiles` SHALL map an API (a client with API scopes) to `auth0` or `rfc9068`; APIs not listed use `auth0`. A JWT access token for an `auth0` API, or for no API, SHALL have the header `typ` `JWT` and the claims `azp` and `gty`; one for an `rfc9068` API SHALL have `typ` `at+jwt` and no `azp` or `gty`. Both SHALL keep IdPify's `client_id` and `jti` and be accepted wherever IdPify accepts access tokens.

#### Scenario: Auth0 token profile access token
- **GIVEN** the Auth0 profile and API `api` with no access token profile set
- **WHEN** `web` gets tokens with `audience=api` and `scope=openid read:messages`
- **THEN** the access token's header has `typ` `JWT`, it has `azp` `web`, and userinfo accepts it

#### Scenario: RFC 9068 token profile access token
- **GIVEN** the Auth0 profile with `access_token_profiles` `{"api": "rfc9068"}`
- **WHEN** `web` gets tokens with `audience=api` and `scope=openid read:messages`
- **THEN** the access token's header has `typ` `at+jwt`, it has `client_id` `web` and `jti`, no `azp`, and userinfo accepts it

### Requirement: Access token profile settings are checked
An `access_token_profiles` value other than `auth0` or `rfc9068`, or a key that is not a client with API scopes, MUST be refused at load.

#### Scenario: Invalid access token profile
- **WHEN** the configuration has `access_token_profiles` `{"api": "jwt"}`, or names a client without API scopes
- **THEN** loading fails with an error naming `access_token_profiles`

### Requirement: ID tokens are not access tokens under Auth0
Under the Auth0 profile an ID token MUST NOT be accepted as an access token, at userinfo, introspection or token exchange, even when the user's custom claims include `jti` or `client_id`. ID tokens and userinfo MUST NOT carry a custom `jti`.

#### Scenario: ID token refused as an access token
- **GIVEN** the Auth0 profile and a user whose custom claims include `jti` and `client_id`
- **WHEN** the user's ID token is sent to `/userinfo`
- **THEN** the response is 401, and the ID token has no `jti`

### Requirement: Device authorization answers as the provider's
With the device flow on, a device authorization at a profile's own path SHALL answer with the members its provider sends: Entra `verification_uri` and `message` without `verification_uri_complete`; Okta and Auth0 `verification_uri` and `verification_uri_complete` without `message`; Google `verification_url` alone. Each also has `device_code`, `user_code`, `expires_in` and `interval`. IdPify's own `/device_authorization` keeps all of its members under every profile.

#### Scenario: Entra device code
- **GIVEN** the Entra profile with tenant `T` and the device flow on
- **WHEN** client `cli` posts `scope=openid` to `/T/oauth2/v2.0/devicecode`
- **THEN** the answer is 200 with `device_code`, `user_code`, `verification_uri` `{issuer}/device`, `expires_in`, `interval` and a `message` naming the URI and the code, and no `verification_uri_complete`

#### Scenario: Okta and Auth0 device codes
- **GIVEN** the Okta profile, and then the Auth0 profile, with the device flow on
- **WHEN** `cli` posts to `/oauth2/default/v1/device/authorize`, and to `/oauth/device/code`
- **THEN** each answer has `verification_uri` and `verification_uri_complete` (the URI with `?user_code=`) and no `message`

#### Scenario: Root path keeps every member
- **GIVEN** the Entra profile with the device flow on
- **WHEN** `cli` posts to `/device_authorization`
- **THEN** the answer has `verification_uri`, `verification_uri_complete` and `message`

### Requirement: Device polling answers as Entra's
With the Entra profile, the device grant's refusals at the tenant token path SHALL be Entra's, in Entra's error body: 400 `authorization_pending` (AADSTS70016), also for polling too fast, as Entra has no `slow_down`; `authorization_declined` (AADSTS65004) after the user declines; `expired_token` (AADSTS70019); and `bad_verification_code` (AADSTS70018) for an unknown device code.

#### Scenario: Entra polling
- **GIVEN** the Entra profile with tenant `T`, the device flow on and a device code of `cli`
- **WHEN** `cli` polls `/T/oauth2/v2.0/token` before the user answers, polls again at once, polls an unknown device code, and polls after the user declines
- **THEN** the answers are 400 `authorization_pending` with `error_codes` `[70016]` twice, 400 `bad_verification_code` with `[70018]`, and 400 `authorization_declined` with `[65004]`, each with an `AADSTS` description

#### Scenario: Entra expiry
- **GIVEN** the Entra profile with tenant `T` and a device code of `cli`
- **WHEN** the code's lifetime passes and `cli` polls `/T/oauth2/v2.0/token`
- **THEN** the answer is 400 `expired_token` with `error_codes` `[70019]`

### Requirement: Device polling answers as Google's, Auth0's and Okta's
At the Google and Auth0 profiles' token paths, the device grant's refusals SHALL use their providers' statuses: Google 428 `authorization_pending`, 403 `slow_down` and 403 `access_denied`, with the descriptions `Precondition Required` and `Forbidden`; Auth0 403 `authorization_pending`, 429 `slow_down`, 403 `access_denied` and 403 `expired_token`, with Auth0's descriptions. Okta's SHALL be RFC 8628's with Okta's pending description. Root paths that are not a provider's keep IdPify's answers.

#### Scenario: Google polling
- **GIVEN** the Google profile with the device flow on and a device code of `tv`
- **WHEN** `tv` polls `/token` before the user answers, polls again at once, and polls after the user denies
- **THEN** the answers are 428 `authorization_pending` (`Precondition Required`), 403 `slow_down` (`Forbidden`) and 403 `access_denied` (`Forbidden`)

#### Scenario: Auth0 polling
- **GIVEN** the Auth0 profile with the device flow on and a device code of `cli`
- **WHEN** `cli` polls `/oauth/token` before the user answers, polls again at once, polls after the user denies, and with another code polls after it expired and once more
- **THEN** the answers are 403 `authorization_pending`, 429 `slow_down` naming the interval, 403 `access_denied`, 403 `expired_token`, and 400 `invalid_grant`

#### Scenario: Okta polling and root paths
- **GIVEN** the Okta profile, and then the Entra profile, each with the device flow on and a device code of `cli`
- **WHEN** `cli` polls before the user answers at `/oauth2/default/v1/token`, and under Entra at `/token`
- **THEN** both answers are 400 `authorization_pending`, the Okta one with `The device authorization is pending. Please try again later.`, and the root one in IdPify's body without `error_codes`

### Requirement: Google device code path
With the Google profile and the device flow on, the server SHALL serve `POST /device/code` as Google's device authorization endpoint, named by discovery's `device_authorization_endpoint`, and allow there only the scopes `openid`, `email` and `profile` (others: 400 `invalid_scope`). Every device grant under the profile SHALL return a refresh token. Without the device flow `/device/code` MUST be 404, and IdPify's `/device` pages MUST work as before.

#### Scenario: Google device flow
- **GIVEN** the Google profile with the device flow on and a confidential client `tv`
- **WHEN** `tv` posts `scope=openid email` to `/device/code`, `alice` approves the code at `/device`, and `tv` polls `/token` with its secret
- **THEN** the device answer is 200 with `verification_url` `{issuer}/device` and no `verification_uri`, and the token answer has an `access_token`, an `id_token` and a `refresh_token` without `offline_access` in the scope

#### Scenario: Google scopes and discovery
- **GIVEN** the Google profile with the device flow on, and then off
- **WHEN** `tv` posts `scope=openid https://www.googleapis.com/auth/calendar` to `/device/code`, and root discovery is read
- **THEN** the answer is 400 `invalid_scope`, discovery's `device_authorization_endpoint` is `{issuer}/device/code`, and with the flow off `/device/code` is 404 and discovery has no `device_authorization_endpoint`

### Requirement: Sign-up and enumeration protection settings
The configuration SHALL accept `emulate.firebase.sign_up` (default `false`), which lets the toolkit create accounts, and `emulate.firebase.email_enumeration_protection` (default `true`, as in Firebase projects since 2023). With protection off, the sign-in path SHALL answer `EMAIL_NOT_FOUND` for an unknown email and `INVALID_PASSWORD` for a wrong password or a user without one, instead of `INVALID_LOGIN_CREDENTIALS`.

#### Scenario: Defaults
- **GIVEN** the Firebase profile with toolkit client `web` and neither setting
- **WHEN** a sign-up is posted, and an unknown email is posted to the sign-in path
- **THEN** they answer 400 with `error.message` `ADMIN_ONLY_OPERATION` and `INVALID_LOGIN_CREDENTIALS`

#### Scenario: Sign-in errors without enumeration protection
- **GIVEN** the Firebase profile with toolkit client `web` and `emulate.firebase.email_enumeration_protection` `false`
- **WHEN** `alice`'s email is posted with a wrong password, an unknown email is posted, and a user without a password is posted with any password
- **THEN** they answer 400 with `error.message` `INVALID_PASSWORD`, `EMAIL_NOT_FOUND` and `INVALID_PASSWORD`, and no `idToken`

### Requirement: Sign-up with email and password
With `sign_up` on, `accounts:signUp` SHALL create an enabled user from the JSON `email` (in lower case, also its username), `password` and optional `displayName`, its email not verified, provisioned like any new user, and answer 200 with `kind` `identitytoolkit#SignupNewUserResponse`, `idToken`, `refreshToken`, `expiresIn`, `localId` and `email`. The ID token SHALL be the sign-in's, with `amr` `["pwd"]`.

#### Scenario: Sign-up
- **GIVEN** the Firebase profile with toolkit client `web` and `sign_up` on
- **WHEN** `{"email":"New@Example.com","password":"secret1","displayName":"New User","returnSecureToken":true}` is posted to the sign-up path, then that email and password to the sign-in path, and the sign-up's `idToken` to the lookup path
- **THEN** the sign-up answers 200 with `email` `new@example.com`, a `localId`, a `refreshToken` and an `idToken` with `firebase.sign_in_provider` `password` and `email_verified` `false`; the sign-in answers 200 with the same `localId`; and the lookup returns `emailVerified` `false` and `displayName` `New User`

### Requirement: Sign-up refusals
A sign-up MUST be refused, creating nothing, with `ADMIN_ONLY_OPERATION` when `sign_up` is off or without email and password (an anonymous sign-up), `MISSING_PASSWORD`, `MISSING_EMAIL`, `INVALID_EMAIL`, `WEAK_PASSWORD : Password should be at least 6 characters`, `EMAIL_EXISTS` for any user's email in any case, `UNSUPPORTED_TENANT_OPERATION` with `tenantId`, and `OPERATION_NOT_ALLOWED` when the toolkit client requires a second factor.

#### Scenario: Refused sign-ups
- **GIVEN** the Firebase profile with toolkit client `web`, `sign_up` on, and `alice` with email `alice@example.com`
- **WHEN** sign-ups are posted with `{}`, an email without a password, a password without an email, the email `not-an-email`, the password `12345`, the email `Alice@Example.com`, and a `tenantId`
- **THEN** they answer 400 with `error.message` `ADMIN_ONLY_OPERATION`, `MISSING_PASSWORD`, `MISSING_EMAIL`, `INVALID_EMAIL`, `WEAK_PASSWORD : Password should be at least 6 characters`, `EMAIL_EXISTS` and `UNSUPPORTED_TENANT_OPERATION`, and no user is created

#### Scenario: Sign-up with a second factor required
- **GIVEN** the Firebase profile with toolkit client `web`, whose MFA policy is `required`, and `sign_up` on
- **WHEN** a valid sign-up is posted
- **THEN** the response is 400 with `error.message` starting with `OPERATION_NOT_ALLOWED` and no user is created

### Requirement: Loopback redirect ports follow the provider
At an emulation profile's authorization paths a redirect URI SHALL match by the provider's rule: Entra ignores the port of an `http` redirect URI on `localhost`, `127.0.0.1` or `[::1]`; Google follows RFC 8252 as IdPify's own paths do; Okta, Auth0 (whose path is `/authorize`) and Cognito MUST get the registered port. Scheme, host, path and query MUST always match exactly. IdPify's own `/authorize` keeps its rule under every other profile.

#### Scenario: Entra ignores the localhost port
- **GIVEN** the Entra profile and a client registered with `http://localhost/callback`
- **WHEN** a browser requests the tenant's `/oauth2/v2.0/authorize` with `redirect_uri=http://localhost:53817/callback` and `alice` signs in
- **THEN** the browser is redirected to `http://localhost:53817/callback` with a `code`

#### Scenario: Entra keeps the rest of a localhost URI exact
- **GIVEN** the Entra profile and a client registered with `http://localhost/callback`
- **WHEN** a browser requests the tenant's `/oauth2/v2.0/authorize` with `redirect_uri=http://localhost:53817/other`
- **THEN** the response is 400 with an "Invalid redirect_uri" page

#### Scenario: Google accepts any loopback port
- **GIVEN** the Google profile and a client registered with `http://127.0.0.1/callback`
- **WHEN** a browser requests Google's authorization path with `redirect_uri=http://127.0.0.1:53817/callback` and `alice` signs in
- **THEN** the browser is redirected to `http://127.0.0.1:53817/callback` with a `code`

#### Scenario: Okta, Auth0 and Cognito need the registered port
- **GIVEN** in turn the Okta, Auth0 and Cognito profiles, each with a client registered with `http://127.0.0.1:8080/callback`
- **WHEN** a browser requests the provider's authorization path with `redirect_uri=http://127.0.0.1:53817/callback`
- **THEN** each response is 400 with an "Invalid redirect_uri" page, and the same request with `redirect_uri=http://127.0.0.1:8080/callback` proceeds to sign-in

#### Scenario: IdPify's own path keeps its rule under an exact-port profile
- **GIVEN** the Okta profile and a client registered with `http://127.0.0.1/callback`
- **WHEN** a browser requests IdPify's own `/authorize` with `redirect_uri=http://127.0.0.1:53817/callback`
- **THEN** the request proceeds to sign-in

### Requirement: Keycloak profile settings
The configuration SHALL accept `keycloak` as `emulate.profile`, with settings under `emulate.keycloak`: `realm` (`master` when empty; 1 to 64 letters, digits, `.`, `_` or `-`, not `.` or `..`) and `client_roles` (optional: by client ID, then by IdPify group, a list of role names). Loading MUST fail naming the setting for any other value, also when the profile is not chosen.

#### Scenario: Default realm
- **GIVEN** `emulate.profile` is `keycloak` and `emulate.keycloak` is absent
- **WHEN** the configuration is loaded
- **THEN** loading succeeds and the realm is `master`

#### Scenario: Named realm
- **GIVEN** `emulate.profile` is `keycloak` and `emulate.keycloak.realm` is `shop-test`
- **WHEN** the configuration is loaded
- **THEN** loading succeeds and the realm is `shop-test`

#### Scenario: Invalid realm name
- **WHEN** `emulate.keycloak.realm` is `my realm`, `a/b`, `..` or 65 letters
- **THEN** loading fails naming `emulate.keycloak.realm`

#### Scenario: Invalid client roles
- **WHEN** `emulate.keycloak.client_roles` gives client `web` the group `staff` with the role `""`
- **THEN** loading fails naming `emulate.keycloak.client_roles`

#### Scenario: Keycloak settings checked when not chosen
- **WHEN** `emulate.profile` is `none` and `emulate.keycloak.realm` is `a/b`
- **THEN** loading fails naming `emulate.keycloak.realm`

### Requirement: Keycloak issuer and paths
With the Keycloak profile and realm `R`, the OIDC issuer SHALL be `{issuer}/realms/R`. The server SHALL serve `/realms/R/.well-known/openid-configuration` and, under `/realms/R/protocol/openid-connect/`, `auth`, `token`, `userinfo` (GET and POST), `certs`, `logout`, `token/introspect`, `revoke`, `ext/par/request`, `auth/device` with the device flow on and `ext/ciba/auth` with CIBA on. Other realms MUST be 404.

#### Scenario: Code flow at the realm paths
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** `alice` completes the code flow for `web` at `/realms/shop-test/protocol/openid-connect/auth` and `…/token`
- **THEN** the ID token's and the access token's `iss` is `{issuer}/realms/shop-test`, and both verify with the keys from `…/certs`

#### Scenario: Realm discovery
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** `/realms/shop-test/.well-known/openid-configuration` is requested
- **THEN** the response is 200 with `issuer` `{issuer}/realms/shop-test`, every endpoint under `{issuer}/realms/shop-test/protocol/openid-connect/`, and `end_session_endpoint` `…/logout`

#### Scenario: Another realm
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** `/realms/master/.well-known/openid-configuration` or `/realms/master/protocol/openid-connect/token` is requested
- **THEN** the response is 404

#### Scenario: Token with the configured issuer refused
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** `…/token/introspect` receives, from an authenticated client, an access token signed by the server's current key whose `iss` is the configured issuer
- **THEN** the response is 200 with `active` `false`

### Requirement: Keycloak loopback redirect URIs
At the Keycloak authorization path, an `http` redirect URI on `localhost`, `127.0.0.1` or `[::1]` SHALL match a registered URI that has no port whatever port it names, and MUST match a URI registered with a port only at that port; everything but the port is compared exactly.

#### Scenario: Keycloak ignores the port of a loopback URI registered without one
- **GIVEN** the Keycloak profile and a client with redirect URIs `http://localhost/callback` and `http://127.0.0.1:8080/callback`
- **WHEN** it asks the realm's `auth` path for `http://localhost:53817/callback`, and then for `http://127.0.0.1:53817/callback`
- **THEN** the first returns a code to `http://localhost:53817/callback`, and the second is refused as an unregistered redirect URI

### Requirement: Keycloak grants
At the Keycloak token path the server SHALL take the code, client credentials, password (with the test-mode password grant on), refresh, device code and CIBA grants and RFC 8693 token exchange, and MUST refuse any other grant type, the on-behalf-of `jwt-bearer` grant included, with 400 `unsupported_grant_type` and `Unsupported grant_type`, before client authentication; realm discovery SHALL leave out the `jwt-bearer` grant type. DPoP SHALL work as at `/token`.

#### Scenario: Client credentials at the realm
- **GIVEN** the Keycloak profile and confidential client `svc`
- **WHEN** `svc` sends `grant_type=client_credentials` to `…/protocol/openid-connect/token`
- **THEN** the response is 200 with an access token whose `azp` is `svc` and `preferred_username` is `service-account-svc`

#### Scenario: On-behalf-of refused at the realm
- **GIVEN** the Keycloak profile, `api-a` allowed to exchange, and an access token for `alice` addressed to `api-a`
- **WHEN** `api-a` sends the on-behalf-of `jwt-bearer` grant to `…/protocol/openid-connect/token`
- **THEN** the response is 400 `unsupported_grant_type` with `error_description` `Unsupported grant_type`, no token is issued, and realm discovery's `grant_types_supported` has no `jwt-bearer` grant type

### Requirement: Keycloak subject identifiers
With the Keycloak profile, a user's `sub` SHALL be the user ID in lower case when it is a UUID, otherwise a name-based UUID of the user ID in a namespace derived from the realm issuer, the same on every start; every place that reads a `sub` back (userinfo, introspection, logout hints, token exchange) SHALL find the user by it.

#### Scenario: Derived subject
- **GIVEN** the Keycloak profile with realm `shop-test` and user `alice` with ID `alice`
- **WHEN** `alice` gets an ID token and calls userinfo with the access token
- **THEN** the ID token's `sub` is a UUID, the access token's `sub` is the same, and userinfo answers 200 with that `sub` and `preferred_username` `alice`

#### Scenario: Subject of a deleted user
- **GIVEN** the Keycloak profile and an access token for `alice`
- **WHEN** `alice` is deleted and the token is sent to `…/protocol/openid-connect/userinfo`
- **THEN** the response is 401 and names no user

### Requirement: Keycloak access token claims
With the Keycloak profile, an access token SHALL carry `typ` `Bearer`, `azp` the client ID, `sid` the session's ID for a user, `scope`, `preferred_username` and the granted profile and email claims, `allowed-origins` (the client's allowed origins and redirect URI origins), and `realm_access` and `resource_access` (Keycloak roles). It MUST NOT carry `groups` unless `microprofile-jwt` is granted.

#### Scenario: Access token shape
- **GIVEN** the Keycloak profile, realm `shop-test`, client `web` with redirect URI `https://app.test/cb`, and `alice` in group `staff`
- **WHEN** `alice` completes the code flow for `web` with scope `openid`
- **THEN** the access token has `typ` `Bearer`, `azp` `web`, a `sid` equal to the ID token's, `allowed-origins` `["https://app.test"]`, `preferred_username` `alice`, `email`, and no `groups`

#### Scenario: Changed access token refused at userinfo
- **GIVEN** the Keycloak profile and an access token for `alice` whose signature was changed
- **WHEN** it is sent to `…/protocol/openid-connect/userinfo`
- **THEN** the response is 401 and names no claim

### Requirement: Keycloak roles and audience
With the Keycloak profile, `realm_access.roles` SHALL be `default-roles-{realm}`, `offline_access`, `uma_authorization` and the user's groups; `resource_access` SHALL hold `account` with `manage-account`, `manage-account-links` and `view-profile`, and each client whose `client_roles` give one of the user's groups a role. An access token's `aud` SHALL be those clients other than the requester, or the IdPify API a scope names. App-only tokens carry no `account` roles.

#### Scenario: Client roles from groups
- **GIVEN** the Keycloak profile, `client_roles` giving client `orders` the role `reader` for group `staff`, and `alice` in `staff`
- **WHEN** `alice` gets an access token for `web`
- **THEN** `realm_access.roles` contains `default-roles-{realm}` and `staff`, `resource_access.orders.roles` is `["reader"]`, `resource_access.account.roles` has the three account roles, and `aud` is `["orders","account"]`

#### Scenario: No client roles for the user
- **GIVEN** the Keycloak profile and `bob`, who is in no group with client roles
- **WHEN** `bob` gets an access token for `web`
- **THEN** `resource_access` has only `account` and `aud` is `account`

#### Scenario: Roles not in the ID token or userinfo
- **GIVEN** the Keycloak profile and `alice` with client roles
- **WHEN** `alice` gets an ID token and calls userinfo
- **THEN** neither has `realm_access` or `resource_access`

### Requirement: Keycloak ID token and userinfo claims
With the Keycloak profile, an ID token SHALL carry `typ` `ID`, `azp` the client ID, `sid`, `acr` `1` (or `2` when the sign-in used two factors), `preferred_username` and the profile and email claims. Userinfo SHALL answer `sub`, `preferred_username` and the profile and email claims, and MUST refuse a token granted without `openid` with 403.

#### Scenario: ID token shape
- **GIVEN** the Keycloak profile
- **WHEN** `alice` signs in with a password and the code flow for `web` completes
- **THEN** the ID token has `typ` `ID`, `azp` `web`, `acr` `1`, `preferred_username` `alice` and `name`

#### Scenario: Two-factor ID token
- **GIVEN** the Keycloak profile and `bob`, who has TOTP
- **WHEN** `bob` signs in with password and TOTP for `web`
- **THEN** the ID token's `acr` is `2`

#### Scenario: Userinfo without openid
- **GIVEN** the Keycloak profile and an access token from `svc`'s client credentials grant
- **WHEN** it is sent to `…/protocol/openid-connect/userinfo`
- **THEN** the response is 403 with `WWW-Authenticate` naming `insufficient_scope` and `Missing openid scope`

### Requirement: Keycloak default scopes
With the Keycloak profile, the scopes `profile` and `email` SHALL be granted with every request, as Keycloak's default client scopes, and the token response's `scope` SHALL list them. The `microprofile-jwt` scope SHALL add `upn` (the username) and `groups` (the realm roles) to the access and ID tokens. A scope the client may not use MUST still be refused as without the profile.

#### Scenario: Default scopes granted
- **GIVEN** the Keycloak profile
- **WHEN** `alice` completes the code flow for `web` with scope `openid`
- **THEN** the token response's `scope` contains `openid`, `profile` and `email`, and the ID token has `name` and `email`

#### Scenario: MicroProfile JWT scope
- **GIVEN** the Keycloak profile and `alice` in group `staff`
- **WHEN** `alice` completes the code flow with scope `openid microprofile-jwt`
- **THEN** the access token has `upn` `alice` and `groups` containing `staff` and `offline_access`

#### Scenario: Unknown API scope still refused
- **GIVEN** the Keycloak profile and an API `api-a` that exposes only `read`
- **WHEN** `web` asks for scope `openid api://api-a/nope`
- **THEN** the redirect carries `invalid_scope`, as without the profile

### Requirement: Keycloak refresh tokens and token response
With the Keycloak profile, a code, password or device grant for a user SHALL get a refresh token without `offline_access`. A refresh token SHALL be a JWT signed HS512 with `typ` `Refresh` (`Offline` with `offline_access`), `iss`, `aud` the issuer, `sub`, `azp`, `sid`, `scope`, `jti`, `iat` and `exp`. A refresh SHALL return a new one and the old one SHALL stay usable until it expires. Responses SHALL add `refresh_expires_in`, `not-before-policy` `0` and `session_state`.

#### Scenario: Refresh token shape
- **GIVEN** the Keycloak profile
- **WHEN** `alice` completes the code flow for `web` with scope `openid`
- **THEN** the response has a `refresh_token` whose header has `alg` `HS512` and whose payload has `typ` `Refresh`, `azp` `web` and `exp` equal to `iat` plus `refresh_expires_in`, and the response has `session_state` equal to the ID token's `sid`

#### Scenario: Old refresh token still usable
- **GIVEN** the Keycloak profile and a refresh token `T1` for `alice`
- **WHEN** `web` refreshes with `T1`, gets `T2`, and then refreshes with `T1` again
- **THEN** both refreshes answer 200 with a new access token, and the refresh tokens differ

#### Scenario: Changed refresh token refused
- **GIVEN** the Keycloak profile and a refresh token for `alice`
- **WHEN** `web` refreshes with the token with one payload character changed
- **THEN** the response is 400 `invalid_grant` with `error_description` `Invalid refresh token`

### Requirement: Keycloak client authentication errors
At the Keycloak token path the server SHALL refuse an unknown client with 401 `invalid_client` and a wrong client secret with 401 `unauthorized_client`, both with `error_description` `Invalid client or Invalid client credentials`.

#### Scenario: Wrong client secret at the realm
- **GIVEN** the Keycloak profile and client `web`
- **WHEN** `web` sends a code with a wrong secret to `…/protocol/openid-connect/token`
- **THEN** the response is 401 with `error` `unauthorized_client` and `error_description` `Invalid client or Invalid client credentials`, and the code can still be redeemed

### Requirement: Keycloak grant errors
At the Keycloak token path the server SHALL refuse a grant with `invalid_grant` and Keycloak's description: `Invalid user credentials`, `Code not valid`, `Incorrect redirect_uri`, `PKCE verification failed: Code mismatch`, `PKCE code verifier not specified` and `Invalid refresh token`. IdPify's other token paths keep IdPify's wording.

#### Scenario: Code used twice at the realm
- **GIVEN** the Keycloak profile and a code redeemed once by `web`
- **WHEN** `web` sends it again
- **THEN** the response is 400 `invalid_grant` with `error_description` `Code not valid`

#### Scenario: Wrong password at the realm
- **GIVEN** the Keycloak profile with the test-mode password grant on
- **WHEN** `web` sends the password grant for `alice` with a wrong password
- **THEN** the response is 400 `invalid_grant` with `error_description` `Invalid user credentials`

#### Scenario: PKCE refused at the realm
- **GIVEN** the Keycloak profile and a code `web` asked for with an S256 `code_challenge`
- **WHEN** `web` redeems it with a wrong `code_verifier`, and another such code without one
- **THEN** the answers are 400 `invalid_grant` with `error_description` `PKCE verification failed: Code mismatch` and `PKCE code verifier not specified`

#### Scenario: Root token path keeps IdPify's errors
- **GIVEN** the Keycloak profile and client `web`
- **WHEN** `web` sends a code with a wrong secret to `/token`
- **THEN** the response is IdPify's 401 `invalid_client`, as without the profile

### Requirement: Keycloak userinfo and introspection answers
At the Keycloak userinfo path a missing token SHALL get 401 with `WWW-Authenticate: Bearer realm="{realm}"` and an invalid or expired one 401 with `error="invalid_token"` and `error_description="Token verification failed"` in that header, with an empty body. Introspection of an active access token SHALL add `username`, `client_id` and `token_type` `Bearer`.

#### Scenario: Expired token at the realm's userinfo
- **GIVEN** the Keycloak profile, realm `shop-test` and an expired access token for `alice`
- **WHEN** it is sent to `…/protocol/openid-connect/userinfo`
- **THEN** the response is 401 with an empty body and `WWW-Authenticate` `Bearer realm="shop-test", error="invalid_token", error_description="Token verification failed"`

#### Scenario: Introspection at the realm
- **GIVEN** the Keycloak profile and an access token for `alice` from `web`
- **WHEN** `web` introspects it at `…/protocol/openid-connect/token/introspect`
- **THEN** the answer has `active` `true`, `username` `alice`, `client_id` `web` and `token_type` `Bearer`

### Requirement: Keycloak authorization response
With the Keycloak profile, a successful authorization response SHALL carry `session_state`, the session's ID, next to `code` (or the tokens) and `iss`. An error response SHALL carry no `session_state`.

#### Scenario: Session state in the response
- **GIVEN** the Keycloak profile
- **WHEN** `alice` completes the authorization step for `web`
- **THEN** the redirect has `code`, `iss` `{issuer}/realms/{realm}` and `session_state` equal to the `sid` of the ID token the code gives

#### Scenario: Denied request without session state
- **GIVEN** the Keycloak profile and a client `web` asking for consent
- **WHEN** `alice` declines
- **THEN** the redirect has `error` `access_denied` and no `session_state`

### Requirement: Keycloak logout hints
At the Keycloak logout path, a `post_logout_redirect_uri` without `id_token_hint` or `client_id` SHALL be refused with 400; an `id_token_hint` that is not an ID token of this realm, or a `client_id` that differs from its `azp`, SHALL be refused with 400; an unregistered redirect URI SHALL be refused with 400. A refusal MUST keep the session. With a valid hint, the session ends without asking and the browser goes to the redirect URI with `state`.

#### Scenario: Logout with a hint
- **GIVEN** the Keycloak profile and `alice` signed in to `web` with ID token `I`
- **WHEN** the browser opens `…/logout?id_token_hint=I&post_logout_redirect_uri=https://app.test/bye&state=s1`
- **THEN** the session ends and the response redirects to `https://app.test/bye?state=s1`

#### Scenario: Redirect without hint or client
- **GIVEN** the Keycloak profile and `alice` signed in
- **WHEN** the browser opens `…/logout?post_logout_redirect_uri=https://app.test/bye`
- **THEN** the response is 400 naming `id_token_hint` and `alice` is still signed in

#### Scenario: Client differs from the hint
- **GIVEN** the Keycloak profile and an ID token `I` for `web`
- **WHEN** the browser opens `…/logout?id_token_hint=I&client_id=other`
- **THEN** the response is 400 naming `id_token_hint` and the session stays

### Requirement: Keycloak logout confirmation
At the Keycloak logout path, a request without a valid `id_token_hint`, or whose hint's `sid` is not the browser's session, SHALL show a confirmation page instead of ending the session; signing out there is a POST with the session's CSRF token, after which a `post_logout_redirect_uri` registered for the `client_id` is followed with `state`. A POST without a valid CSRF token MUST keep the session.

#### Scenario: Confirmation with only a client ID
- **GIVEN** the Keycloak profile and `alice` signed in to `web`
- **WHEN** the browser opens `…/logout?client_id=web&post_logout_redirect_uri=https://app.test/bye`, then submits the page's form
- **THEN** the first response is 200 with the confirmation page and `alice` still signed in, and the second ends the session and redirects to `https://app.test/bye`

#### Scenario: Confirmation without a CSRF token
- **GIVEN** the Keycloak profile, `alice` signed in, and the confirmation page shown
- **WHEN** the form is posted without its CSRF token
- **THEN** the response is 400 and `alice` is still signed in

### Requirement: Keycloak back-channel logout by refresh token
A POST to the Keycloak logout path with a `refresh_token` and client authentication SHALL end the session the refresh token belongs to, notify its other apps as any logout does, and answer 204. A refresh token of another client, an unknown one or failed client authentication MUST end nothing and answer 400 `invalid_grant` or 401 `unauthorized_client`.

#### Scenario: Server-side logout
- **GIVEN** the Keycloak profile and a refresh token `T` of `web` for `alice`'s session `S`
- **WHEN** `web` POSTs `refresh_token=T` with its secret to `…/protocol/openid-connect/logout`
- **THEN** the response is 204, session `S` is gone and refreshing with `T` is refused

#### Scenario: Refresh token of another client
- **GIVEN** the Keycloak profile and a refresh token `T` of `web` for `alice`
- **WHEN** client `other` POSTs `refresh_token=T` with its own secret to the logout path
- **THEN** the response is 400 `invalid_grant` and the session stays

### Requirement: Keycloak refresh tokens end with the session
With the Keycloak profile, ending a session on purpose (a sign-out in the browser, a SAML logout, the server-side sign-out, an administrator's revocation) SHALL make the refresh tokens issued in that session stop working, except offline tokens (those granted with `offline_access`), which MUST keep working as in Keycloak. The server-side sign-out with an offline token SHALL end that session's offline tokens instead, and MUST leave the browser session.

#### Scenario: Browser sign-out ends refresh tokens
- **GIVEN** the Keycloak profile and `alice` signed in to `web` with a refresh token `T`
- **WHEN** she signs out at the realm's logout path with an `id_token_hint`
- **THEN** refreshing with `T` is refused with `invalid_grant`

#### Scenario: Offline token survives sign-out
- **GIVEN** the Keycloak profile and `alice` signed in to `web` with an offline token `O` (scope `openid offline_access`)
- **WHEN** her session ends by a browser sign-out
- **THEN** refreshing with `O` still succeeds

#### Scenario: Server-side sign-out with an offline token
- **GIVEN** the Keycloak profile, `alice` signed in to `web` in a browser, and offline tokens `O1` of that session and `O2` of another
- **WHEN** `web` POSTs `refresh_token=O1` with its secret to the logout path
- **THEN** the answer is 204, refreshing with `O1` is refused, refreshing with `O2` still succeeds, and the browser is still signed in

### Requirement: SAML at the Keycloak realm
With the Keycloak profile and realm `R`, every SAML message and the metadata at `/saml/metadata` SHALL use `{issuer}/realms/R` as the IdP entity ID. `/realms/R/protocol/saml` SHALL take AuthnRequests and LogoutRequests and LogoutResponses over HTTP-Redirect and HTTP-POST, and SOAP logout; `/realms/R/protocol/saml/descriptor` SHALL serve metadata listing those URLs. Signature checks MUST be as at IdPify's own SAML paths.

#### Scenario: Assertion issued by the realm
- **GIVEN** the Keycloak profile with realm `shop-test` and a service provider
- **WHEN** it sends an AuthnRequest to `/realms/shop-test/protocol/saml` and `alice` signs in
- **THEN** the Response's and the Assertion's `Issuer` are `{issuer}/realms/shop-test` and the signature verifies with the metadata's certificate

#### Scenario: Realm descriptor
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** `/realms/shop-test/protocol/saml/descriptor` is requested
- **THEN** the `EntityDescriptor`'s `entityID` is `{issuer}/realms/shop-test` and its SSO and SLO locations are `{issuer}/realms/shop-test/protocol/saml`

#### Scenario: Unsigned request when signatures are required
- **GIVEN** the Keycloak profile and a service provider that requires signed requests
- **WHEN** it sends an unsigned AuthnRequest to `/realms/{realm}/protocol/saml`
- **THEN** the request is refused as at `/saml/sso`

#### Scenario: SAML unchanged without the profile
- **GIVEN** no profile
- **WHEN** a service provider signs in through `/saml/sso`
- **THEN** the `Issuer` is the configured issuer, and `/realms/master/protocol/saml` is 404

### Requirement: Keycloak SAML role attribute
With the Keycloak profile, an assertion SHALL carry the attribute `Role` with one value per realm role of the user, next to IdPify's attributes. Without the profile no `Role` attribute is added.

#### Scenario: Roles in the assertion
- **GIVEN** the Keycloak profile and `alice` in group `staff`
- **WHEN** `alice` signs in to a service provider
- **THEN** the assertion's `Role` attribute has the values `default-roles-{realm}`, `offline_access`, `uma_authorization` and `staff`

#### Scenario: No role attribute without the profile
- **GIVEN** no profile and `alice` in group `staff`
- **WHEN** `alice` signs in to a service provider
- **THEN** the assertion has no `Role` attribute

### Requirement: Keycloak profile faults
With the Keycloak profile, a client SHALL accept the faults `keycloak_no_audience` (access tokens without `aud`) and `keycloak_missing_roles` (access tokens without `realm_access` and `resource_access`). Loading or saving one without the profile MUST be refused naming the fault and the profile.

#### Scenario: Access token without audience
- **GIVEN** the Keycloak profile and client `web` with fault `keycloak_no_audience`
- **WHEN** `alice` gets tokens for `web`
- **THEN** the access token has no `aud`, and the ID token's `aud` is `web`

#### Scenario: Access token without roles
- **GIVEN** the Keycloak profile and client `web` with fault `keycloak_missing_roles`
- **WHEN** `alice` gets tokens for `web`
- **THEN** the access token has no `realm_access` or `resource_access`, and introspection still answers `active` `true`

#### Scenario: Keycloak fault without the profile
- **WHEN** the config file has no profile and client `web` with fault `keycloak_no_audience`
- **THEN** loading fails naming `keycloak_no_audience` and `keycloak`

### Requirement: The Keycloak profile on the admin overview
With the Keycloak profile, the admin overview's "Emulation profile" row SHALL read "Keycloak" in plain text, and the OpenID Connect card SHALL list the realm issuer and realm discovery URL, with no logos, colours or other branding. The startup log line SHALL carry `profile=keycloak`. Non-administrators MUST NOT see the overview.

#### Scenario: Keycloak on the overview
- **GIVEN** the Keycloak profile with realm `shop-test`
- **WHEN** an administrator opens `/admin`
- **THEN** the Instance card has "Emulation profile" with "Keycloak", and the page lists `{issuer}/realms/shop-test` and `{issuer}/realms/shop-test/.well-known/openid-configuration`

#### Scenario: Keycloak in the startup log
- **GIVEN** the Keycloak profile
- **WHEN** the binary starts
- **THEN** the "idpify listening" log line has `profile=keycloak`

#### Scenario: Keycloak overview for a non-administrator
- **GIVEN** the Keycloak profile and a signed-in user who is not an administrator
- **WHEN** they request `/admin`
- **THEN** the response is 403 and does not name the profile

### Requirement: Mutual TLS at provider paths
The Keycloak realm's paths SHALL offer mTLS client authentication and certificate-bound tokens as the root paths do, and its discovery SHALL list them. At other providers' paths, certificate authentication MUST get 401 `invalid_client`, a client needing bound tokens MUST get 400 `invalid_request`, and discovery MUST NOT list the methods.

#### Scenario: mTLS at the Keycloak realm
- **GIVEN** the Keycloak profile, the server asking for client certificates, and client `svc` with `tls_client_auth` and `tls_client_certificate_bound_access_tokens`
- **WHEN** `svc` asks the realm's token path for a client credentials token with its certificate
- **THEN** the answer is 200 with an access token whose `cnf` `x5t#S256` is the certificate's thumbprint, and the realm's discovery lists `tls_client_auth`

#### Scenario: Certificate missing at the Keycloak realm
- **GIVEN** the Keycloak profile and client `svc` with `tls_client_certificate_bound_access_tokens` and a client secret
- **WHEN** `svc` asks the realm's token path for a token with its secret and no certificate
- **THEN** the answer is 400 `invalid_request` "Client Certification missing for MTLS HoK Token Binding"

#### Scenario: mTLS refused at another provider's paths
- **GIVEN** the Okta profile, the server asking for client certificates, and client `svc` with `tls_client_auth`
- **WHEN** `svc` asks Okta's token path for a token with its certificate
- **THEN** the answer is 401 `invalid_client`, and Okta's discovery lists neither mTLS method

### Requirement: Apple profile setting
The configuration SHALL accept `apple` as `emulate.profile`, with `emulate.apple.team_id` (required with the profile: ten upper-case letters or digits), `emulate.apple.issuer` (`provider`, the default when empty, or `local`) and `emulate.apple.real_user_status` (`0`, `1` or `2`; missing means none). Loading MUST fail naming the setting for a missing or malformed team ID with the profile, or for another issuer or status value.

#### Scenario: Apple profile chosen
- **GIVEN** `emulate.profile` is `apple` and `emulate.apple.team_id` is `TEAM123456`
- **WHEN** the configuration is loaded
- **THEN** loading succeeds and the profile is `apple`

#### Scenario: Invalid Apple settings
- **WHEN** `emulate.apple.team_id` is missing, `team123456` or `TEAM12`, `emulate.apple.issuer` is `apple`, or `emulate.apple.real_user_status` is `3`, with `emulate.profile` `apple`
- **THEN** loading fails naming the setting

### Requirement: Apple issuer and discovery
With the Apple profile the OIDC issuer SHALL be `https://appleid.apple.com`, or the configured issuer with `emulate.apple.issuer` `local`. Root discovery SHALL be Apple's document: the issuer, `authorization_endpoint`, `token_endpoint`, `revocation_endpoint` and `jwks_uri` at `{issuer}/auth/authorize`, `/auth/token`, `/auth/revoke` and `/auth/keys` on the configured host, and Apple's values of the other members, nothing else.

#### Scenario: Apple discovery
- **GIVEN** the Apple profile and `issuer` `http://127.0.0.1:9000`
- **WHEN** `/.well-known/openid-configuration` is requested
- **THEN** `issuer` is `https://appleid.apple.com`, `token_endpoint` is `http://127.0.0.1:9000/auth/token`, `response_types_supported` is `["code"]`, `scopes_supported` is `["openid","email","name"]`, `token_endpoint_auth_methods_supported` is `["client_secret_post"]`, and there is no `userinfo_endpoint`

#### Scenario: Local issuer (Apple)
- **GIVEN** the Apple profile with `emulate.apple.issuer` `local`
- **WHEN** `alice` completes the code flow at `/auth/authorize`
- **THEN** the ID token's `iss` and the discovery `issuer` are the configured issuer

### Requirement: Apple endpoint paths
With the Apple profile the server SHALL serve authorization at `/auth/authorize`, the token endpoint at `/auth/token`, revocation at `/auth/revoke` and the key set at `/auth/keys`. Without the profile these paths MUST be 404. The token endpoint SHALL offer only the code and refresh grants (`unsupported_grant_type` otherwise) and ignore DPoP proofs.

#### Scenario: Code flow through Apple paths
- **GIVEN** the Apple profile and client `web` with an ES256 key
- **WHEN** `alice` authorizes `web` at `/auth/authorize` and `web` redeems the code at `/auth/token` with its client secret JWT
- **THEN** the answer has `access_token`, `token_type` `Bearer`, `expires_in` 3600, `refresh_token` and `id_token`, and the ID token verifies with `/auth/keys`

#### Scenario: Apple paths without the profile
- **GIVEN** no `emulate` block
- **WHEN** `/auth/authorize`, `/auth/token` and `/auth/keys` are requested
- **THEN** each answers 404

#### Scenario: Grants Apple lacks
- **GIVEN** the Apple profile and client `web`
- **WHEN** `web` sends `grant_type=client_credentials` to `/auth/token` with its client secret JWT
- **THEN** the answer is 400 `{"error":"unsupported_grant_type"}`

### Requirement: Apple client secret
At `/auth/token` and `/auth/revoke` a client SHALL authenticate with `client_id` and `client_secret` in the form, the secret an ES256 JWT signed with the client's P-256 key named by `kid`, with `iss` the team ID, `sub` the client ID, `aud` `https://appleid.apple.com`, `iat` not in the future and `exp` in the future at most 15777000 seconds after `iat`. Anything else, and HTTP Basic, MUST be answered 400 `{"error":"invalid_client"}`.

#### Scenario: Client secret accepted
- **GIVEN** the Apple profile and client `web` whose keys hold an ES256 key `k1`
- **WHEN** `web` redeems a code with a client secret signed by `k1` with `kid` `k1`, `iss` the team ID, `sub` `web`, `aud` `https://appleid.apple.com` and `exp` an hour ahead
- **THEN** the answer is 200

#### Scenario: Client secret refused
- **GIVEN** the Apple profile and client `web` with key `k1`
- **WHEN** the client secret has another team ID, `sub` `other`, `aud` the configured issuer, an `exp` seven months after `iat`, an expired `exp`, a signature by another key, or is sent with HTTP Basic
- **THEN** each answer is 400 `{"error":"invalid_client"}` and the code stays unused

### Requirement: Apple authorization rules
At `/auth/authorize` `response_type` SHALL be `code` or `code id_token`; `id_token` needs `response_mode` `fragment` or `form_post`, and a request with the `name` or `email` scope needs `form_post`. Other requests MUST be refused with `invalid_request` (`unsupported_response_type` for the type). A cancelled sign-in SHALL answer `error=user_cancelled_authorize`.

#### Scenario: Scope without form_post
- **GIVEN** the Apple profile
- **WHEN** `web` asks for `scope=name email` with `response_mode=query`, and for `response_type=code id_token` with `response_mode=query`
- **THEN** both are answered `error=invalid_request`, and `response_type=id_token` is answered `error=unsupported_response_type`

#### Scenario: Cancelled sign-in
- **GIVEN** the Apple profile
- **WHEN** `alice` starts an authorization at `/auth/authorize` and cancels on the sign-in page
- **THEN** the redirect carries `error=user_cancelled_authorize` and the request's `state`

### Requirement: Apple user on the first authorization
With `form_post`, the first authorization of a client by a user SHALL post a `user` field: JSON with `name` (`firstName`, `lastName`) for the `name` scope and `email` for the `email` scope. Later authorizations of that client by that user MUST carry no `user`. The record is kept in the store per user and client; `/test/reset` forgets it.

#### Scenario: User on the first authorization only
- **GIVEN** the Apple profile and user `alice` named `Alice Example`
- **WHEN** `alice` authorizes `web` twice with `scope=name email` and `response_mode=form_post`, sharing her email
- **THEN** the first post has `user` `{"name":{"firstName":"Alice","lastName":"Example"},"email":"alice@x.test"}` and the second has no `user`

### Requirement: Apple hide my email
On the first authorization with the `email` scope the user SHALL choose Share My Email or Hide My Email. Hidden, the email in the `user` field and in ID tokens SHALL be a relay address at `privaterelay.appleid.com`, the same for the user across the team's clients, with `is_private_email` true; shared, it is the user's email with `is_private_email` false. Later authorizations keep the choice.

#### Scenario: Email hidden
- **GIVEN** the Apple profile
- **WHEN** `alice` authorizes `web` with `scope=email` and `response_mode=form_post`, chooses Hide My Email, and later authorizes `web` again
- **THEN** both ID tokens have the same `email` ending in `@privaterelay.appleid.com` and `is_private_email` true, and the first `user` field has that email

### Requirement: Apple subject and claims
With the Apple profile `sub` SHALL be `NNNNNN.<32 hex>.NNNN`, the same for a user across the team's clients, and the server SHALL find the user back from it. ID tokens SHALL carry `nonce_supported` true, `email`, `email_verified` true and `is_private_email` when the user's authorization of the client included `email`, and `real_user_status` on the first authorization when configured, but no name.

#### Scenario: Apple claims
- **GIVEN** the Apple profile with `emulate.apple.real_user_status` 2
- **WHEN** `alice` authorizes `web` twice with `scope=name email` and `response_mode=form_post`
- **THEN** both ID tokens have a `sub` of that form, `nonce_supported` true, `email_verified` true and no `name`, and only the first has `real_user_status` 2

### Requirement: Apple tokens and revocation
With the Apple profile access tokens SHALL be opaque, a code grant SHALL get a refresh token without `offline_access`, and a refresh SHALL answer `access_token`, `token_type`, `expires_in` and `id_token` without a new refresh token. `/auth/revoke` SHALL answer 200 with no body for any token, and a revoked refresh token MUST then be refused with `invalid_grant`. Errors there and at `/auth/token` SHALL be `{"error": code}` only.

#### Scenario: Refresh without a new refresh token
- **GIVEN** the Apple profile and a refresh token of `web`
- **WHEN** `web` refreshes at `/auth/token` twice with the same refresh token
- **THEN** both answers have `id_token` and no `refresh_token`

#### Scenario: Revoked refresh token
- **GIVEN** the Apple profile and a refresh token of `web`
- **WHEN** `web` revokes it at `/auth/revoke`, revokes `unknown` too, and then refreshes with it
- **THEN** both revocations answer 200 with no body, and the refresh answers 400 `{"error":"invalid_grant"}` with no other member

### Requirement: Apple profile faults
With the Apple profile a client's fault MAY be `apple_string_booleans`, which sends `email_verified` and `is_private_email` as the strings `"true"` and `"false"`, or `apple_no_user`, which leaves the `user` field out of the first authorization. Under another profile loading MUST fail naming the fault and the profile.

#### Scenario: Booleans as strings
- **GIVEN** the Apple profile and `web` with fault `apple_string_booleans`
- **WHEN** `alice` authorizes `web` with `scope=email` and `response_mode=form_post`, sharing her email
- **THEN** the ID token has `email_verified` `"true"` and `is_private_email` `"false"`

#### Scenario: No user on the first authorization
- **GIVEN** the Apple profile and `web` with fault `apple_no_user`
- **WHEN** `alice` authorizes `web` for the first time with `scope=name` and `response_mode=form_post`
- **THEN** the post has a `code` and no `user`

#### Scenario: Apple fault under another profile
- **GIVEN** no `emulate` block
- **WHEN** a client's fault is `apple_no_user`
- **THEN** loading fails naming the fault and the Apple profile

### Requirement: Apple clients use RS256
Under the Apple profile a client's ID token and access token algorithms SHALL be RS256 or unset, as Apple signs with RS256 only; the config file MUST refuse another, naming the client, the setting and the profile.

#### Scenario: Config file client with ES256 under Apple
- **GIVEN** the Apple profile, `signing.algorithms` `["ES256"]` and a client with `id_token_signed_response_alg` `ES256`
- **WHEN** the configuration is loaded
- **THEN** loading fails naming the client, `id_token_signed_response_alg` and the Apple profile

### Requirement: Apple profile on the overview
With the Apple profile the admin overview SHALL show the Apple issuer, discovery, token endpoint and key set URLs, and the startup log SHALL name the profile.

#### Scenario: Apple overview
- **GIVEN** the Apple profile and a signed-in admin
- **WHEN** the admin opens the overview
- **THEN** it shows `https://appleid.apple.com` and `{issuer}/auth/keys`

### Requirement: B2C profile setting
The configuration SHALL accept `emulate.profile` `b2c` with `emulate.b2c.tenant` (3 to 26 lower-case letters and digits), `tenant_id` (a GUID), `policies` (names starting `B2C_1_` or `B2C_1A_`, unique ignoring case; default `["B2C_1_signupsignin1"]`) and `policy_claim` (`tfp`, the default, or `acr`). Loading MUST fail when the tenant or tenant ID is missing or a setting is malformed.

#### Scenario: B2C profile chosen
- **GIVEN** a configuration with `emulate.profile` `b2c`, `tenant` `contosob2c` and a tenant ID
- **WHEN** the server starts
- **THEN** it starts with the B2C profile and the default policy `B2C_1_signupsignin1`

#### Scenario: Invalid B2C settings
- **GIVEN** the B2C profile without `tenant_id`, or with `tenant` `Contoso`, a policy `signin`, the policies `B2C_1_a` and `b2c_1_A`, or `policy_claim` `sub`
- **WHEN** the configuration is loaded
- **THEN** loading fails with a message naming the setting

### Requirement: B2C paths and discovery
Under the B2C profile the server SHALL serve B2C's discovery, authorize, token, logout and key paths under `/{t}/{policy}/` for every configured policy (as configured and in lower case) and both tenant segments (`{tenant}.onmicrosoft.com`, the tenant ID), and the same paths without the policy segment with the policy in `p` (ignoring case). The issuer MUST be `{issuer}/{tenant_id}/v2.0/`, and each discovery document MUST name its own policy's endpoints. An unknown policy MUST NOT be served.

#### Scenario: B2C discovery per policy
- **GIVEN** the B2C profile with policies `B2C_1_signin` and `B2C_1A_custom`
- **WHEN** an app fetches `/contosob2c.onmicrosoft.com/b2c_1_signin/v2.0/.well-known/openid-configuration` and `/{tenant_id}/v2.0/.well-known/openid-configuration?p=B2C_1A_CUSTOM`
- **THEN** both answer 200 with issuer `{issuer}/{tenant_id}/v2.0/`, and each document's `authorization_endpoint`, `token_endpoint`, `end_session_endpoint` and `jwks_uri` name its own policy

#### Scenario: Unknown B2C policy
- **GIVEN** the B2C profile with policy `B2C_1_signin`
- **WHEN** an app requests `/contosob2c.onmicrosoft.com/B2C_1_other/oauth2/v2.0/authorize` or `/contosob2c.onmicrosoft.com/oauth2/v2.0/authorize?p=B2C_1_other`
- **THEN** the first is 404 and the second 400, and no sign-in starts

### Requirement: B2C tokens and claims
Tokens issued at a B2C policy's paths SHALL carry `sub` and `oid` the user's object ID, `ver` `1.0` and the policy in `tfp` (or `acr`); the ID token `emails` (an array), `name`, `given_name` and `family_name`, and no `email`, `preferred_username` or `groups`. An API access token MUST carry `aud` the API, `scp` and `azp`. The token response MUST carry `not_before`, `expires_on` and `id_token_expires_in`, and `refresh_token_expires_in` with a refresh token.

#### Scenario: B2C code flow
- **GIVEN** the B2C profile and a client `web` with redirect URI `http://app.test/cb`
- **WHEN** alice signs in through `/contosob2c.onmicrosoft.com/B2C_1_signin/oauth2/v2.0/authorize` and `web` redeems the code at the same policy's token path
- **THEN** the ID token has issuer `{issuer}/{tenant_id}/v2.0/`, `tfp` `B2C_1_signin`, `ver` `1.0`, `sub` equal to `oid`, `emails` `["alice@x.test"]` and no `email` or `preferred_username`, and the response has `not_before`, `expires_on` and `id_token_expires_in`

#### Scenario: B2C API scope
- **GIVEN** the B2C profile and an API client `api` exposing `read`
- **WHEN** `web` asks for `https://contosob2c.onmicrosoft.com/api/read` and, in another request, `https://contosob2c.onmicrosoft.com/api/write`
- **THEN** the first access token has `aud` `api`, `scp` `read` and `azp` `web`, and the second request is refused with `invalid_scope`

### Requirement: B2C policy binding
A code or refresh token issued at a B2C policy SHALL be redeemable only at that policy's token path. At another policy's token path, or for a code issued at IdPify's own `/authorize`, the answer MUST be 400 `invalid_grant` with `AADB2C90088` and the code MUST be used up.

#### Scenario: Code redeemed at its policy
- **GIVEN** a code issued at policy `B2C_1_signin`
- **WHEN** `web` redeems it at `/contosob2c.onmicrosoft.com/oauth2/v2.0/token?p=b2c_1_signin`
- **THEN** the answer is 200

#### Scenario: Code redeemed at another policy
- **GIVEN** a code issued at policy `B2C_1_signin`, and a refresh token issued at it
- **WHEN** `web` redeems them at `B2C_1A_custom`'s token path
- **THEN** each answer is 400 `invalid_grant` whose `error_description` starts with `AADB2C90088: `, and the code cannot be redeemed afterwards

### Requirement: B2C grants and errors
A B2C policy's token path SHALL accept the authorization code, refresh and client credentials grants and refuse every other with 400 `unsupported_grant_type` and `AADB2C90086`. Every refusal there MUST keep its `error` and have an `error_description` of `AADB2C<code>: `, a text, and lines `Correlation ID: <GUID>` and `Timestamp: <time>`. A cancelled sign-in at a B2C authorization path MUST return `error=access_denied` with an `error_description` starting `AADB2C90091: `.

#### Scenario: Grants B2C lacks
- **GIVEN** the B2C profile and the test-mode password grant turned on
- **WHEN** `web` sends the password grant to a policy's token path
- **THEN** the answer is 400 `unsupported_grant_type` with `AADB2C90086: ` and a `Correlation ID` line, and the password grant at `/token` still works

#### Scenario: B2C cancelled sign-in
- **GIVEN** a sign-in started at a B2C policy's authorization path
- **WHEN** the user cancels it
- **THEN** the app's redirect URI gets `error=access_denied`, an `error_description` starting `AADB2C90091: ` and the request's `state`

#### Scenario: B2C client refused
- **GIVEN** the B2C profile
- **WHEN** `web` redeems a code at a policy's token path with a wrong client secret
- **THEN** the answer is 401 `invalid_client` with `AADB2C90081: ` and the code stays unused

### Requirement: B2C profile faults
The faults `b2c_wrong_policy` and `b2c_acr_policy` SHALL apply under the B2C profile only: `b2c_wrong_policy` MUST set `tfp` (or `acr`) to `B2C_1_wrong_policy`, and `b2c_acr_policy` MUST put the policy in `acr` and leave out `tfp`. The configuration MUST refuse them under another profile.

#### Scenario: Wrong policy claim
- **GIVEN** client `web` with fault `b2c_wrong_policy`
- **WHEN** alice signs in at `B2C_1_signin`
- **THEN** the ID token's `tfp` is `B2C_1_wrong_policy`

#### Scenario: Policy in acr
- **GIVEN** client `web` with fault `b2c_acr_policy`
- **WHEN** alice signs in at `B2C_1_signin`
- **THEN** the ID token's `acr` is `B2C_1_signin` and it has no `tfp`

#### Scenario: B2C fault under another profile
- **GIVEN** a configuration without the B2C profile whose client has fault `b2c_wrong_policy`
- **WHEN** the configuration is loaded
- **THEN** loading fails with a message that the fault needs the B2C profile

### Requirement: B2C sign-out and overview
A B2C policy's logout path SHALL end the session as `/logout` does, redirecting only to a registered `post_logout_redirect_uri`. Clients under the profile MUST use RS256. The admin overview MUST show "Azure AD B2C", the issuer and each policy's discovery URL.

#### Scenario: B2C sign-out
- **GIVEN** alice signed in through `B2C_1_signin`
- **WHEN** the browser opens the policy's logout path with a registered `post_logout_redirect_uri` and, later, with an unregistered one
- **THEN** the first ends the session and redirects there, and the second shows an error page without redirecting

#### Scenario: B2C overview
- **GIVEN** the B2C profile with policy `B2C_1_signin`
- **WHEN** an admin opens the overview
- **THEN** the Instance card shows "Azure AD B2C", and the issuer and the policy's discovery URL are listed

### Requirement: Entra External ID setting
With `emulate.entra.external_id` true the Entra profile SHALL behave as an External ID tenant: the `common` and `organizations` paths and user realm discovery MUST NOT be served, the password grant at the tenant token path MUST be refused with `AADSTS70003`, and the overview MUST show "Entra External ID". Without the setting nothing changes.

#### Scenario: External ID tenant
- **GIVEN** the Entra profile with `external_id` true and the test-mode password grant on
- **WHEN** an app fetches the tenant's discovery, `/common/v2.0/.well-known/openid-configuration` and `/common/userrealm/alice`, and sends the password grant to the tenant token path
- **THEN** the tenant's discovery answers 200, the other two 404, and the password grant 400 `unsupported_grant_type` with `AADSTS70003`

#### Scenario: Workforce tenant unchanged
- **GIVEN** the Entra profile without `external_id`
- **WHEN** an app fetches `/common/v2.0/.well-known/openid-configuration` and sends the password grant to the tenant token path
- **THEN** both answer 200

### Requirement: AD FS profile setting
The `emulate.profile` value `adfs` SHALL choose the AD FS profile. `emulate.adfs.domain`, the UPN suffix, MUST be optional, defaulting to the issuer's host name, and MUST be a DNS name when set; the `emulate.adfs` settings MUST be checked even under another profile. The AD FS faults MUST be accepted in the config file only with the profile.

#### Scenario: AD FS domain defaults to the issuer host
- **GIVEN** the issuer `https://idp.test:8443` and `"emulate": {"profile": "adfs"}`
- **WHEN** the configuration is loaded
- **THEN** the AD FS domain is `idp.test`

#### Scenario: AD FS domain refused
- **GIVEN** `"emulate": {"profile": "adfs", "adfs": {"domain": "not a domain"}}`, or the fault `adfs_no_upn` on a client under the profile `none`
- **WHEN** the configuration is loaded
- **THEN** loading fails naming `emulate.adfs.domain`, or the fault and the profile it needs

### Requirement: AD FS paths and discovery
Under the AD FS profile, the server SHALL serve AD FS's discovery, authorization, token (both also with a trailing slash), device authorization, sign-out, userinfo and key paths under `/adfs/`. The discovery document MUST have `issuer` `{issuer}/adfs`, endpoints with AD FS's trailing slashes, `access_token_issuer`, `microsoft_multi_refresh_token` true, pairwise subjects and RS256 only, and no introspection, revocation, registration, PAR, DPoP or mTLS.

#### Scenario: AD FS discovery
- **GIVEN** the AD FS profile and the issuer `http://127.0.0.1:{port}`
- **WHEN** `/adfs/.well-known/openid-configuration` is fetched
- **THEN** `issuer` is `{issuer}/adfs`, `token_endpoint` is `{issuer}/adfs/oauth2/token/`, `access_token_issuer` is `http://127.0.0.1/adfs/services/trust`, `microsoft_multi_refresh_token` is true, and there is no `introspection_endpoint` or `revocation_endpoint`

#### Scenario: AD FS paths absent without the profile
- **GIVEN** the profile `none`
- **WHEN** `/adfs/.well-known/openid-configuration` is fetched
- **THEN** the answer is 404

### Requirement: AD FS tokens and claims
Under the AD FS profile, ID tokens SHALL have `iss` `{issuer}/adfs` and access tokens `iss` `http://{host}/adfs/services/trust`. `sub` MUST be pairwise per client. ID tokens MUST carry `upn` (`{username}@{domain}`), `unique_name` (`{DOMAIN}\{username}`) and `sid`, and user claims only with the `allatclaims` scope. User access tokens MUST carry `upn`, `appid`, `apptype`, `ver` `1.0`, `scp`, `email` and `group`.

#### Scenario: AD FS ID and access tokens
- **GIVEN** the AD FS profile and `alice` in the group `staff`
- **WHEN** `web` redeems a code for `openid`
- **THEN** the ID token has `iss` `{issuer}/adfs`, `upn` `alice@{domain}`, `unique_name` with a backslash and no `email`; the access token has `iss` `http://{host}/adfs/services/trust`, `apptype` `Confidential`, `ver` `1.0` and `group` `staff`

#### Scenario: AD FS pairwise subject
- **GIVEN** the AD FS profile and two clients `web` and `other`
- **WHEN** `alice` signs in to each
- **THEN** each ID token's `sub` differs from the other's, and signing in to `web` again gives the same `sub` as before

#### Scenario: AD FS allatclaims
- **GIVEN** the AD FS profile
- **WHEN** `web` redeems a code for `openid allatclaims`
- **THEN** the ID token carries `email` and `group`

### Requirement: AD FS resource and userinfo
Under the AD FS profile, the `resource` parameter at AD FS's paths SHALL name an API by its client ID or `api://{client ID}`, and the access token MUST be addressed to it; without a resource or API scope its `aud` MUST be `urn:microsoft:userinfo`. `/adfs/userinfo` MUST answer `sub` only and refuse another audience with 401 `MSIS9921`. A refresh MAY name another API in `resource`; the refresh token used MUST keep working, and responses MUST carry `resource`.

#### Scenario: AD FS resource parameter
- **GIVEN** the AD FS profile and the API client `api`
- **WHEN** `web` signs in with `resource=api` and redeems the code
- **THEN** the access token's `aud` is `api` and the token response's `resource` is `api`

#### Scenario: AD FS userinfo audience
- **GIVEN** an access token for `urn:microsoft:userinfo` and one for `api`
- **WHEN** each is sent to `/adfs/userinfo`
- **THEN** the first gets 200 with `sub` only, the second 401 `invalid_token` with `MSIS9921: `

#### Scenario: AD FS multi-resource refresh
- **GIVEN** a refresh token from a sign-in for `urn:microsoft:userinfo` with `offline_access`
- **WHEN** `web` refreshes with `resource=api`, then refreshes again with the same refresh token
- **THEN** the first access token's `aud` is `api`, and the second refresh also answers 200

### Requirement: AD FS grants and errors
An AD FS token path SHALL accept the code, refresh, client credentials, password, device code (also sent as `code`) and on-behalf-of grants, and refuse others with 400 `unsupported_grant_type`. A failed client authentication there MUST answer `invalid_client` starting `MSIS9622: Client authentication failed.`. Without `tokens.refresh_token_ttl`, refresh tokens MUST expire after 8 hours.

#### Scenario: AD FS password grant
- **GIVEN** the AD FS profile and the test-mode password grant turned on
- **WHEN** `web` sends the password grant to `/adfs/oauth2/token`
- **THEN** the answer is 200 with an ID token whose `iss` is `{issuer}/adfs`

#### Scenario: AD FS grant refused
- **GIVEN** a client allowed RFC 8693 token exchange
- **WHEN** it sends `urn:ietf:params:oauth:grant-type:token-exchange` to `/adfs/oauth2/token`
- **THEN** the answer is 400 `unsupported_grant_type`, and `/token` still accepts it

#### Scenario: AD FS client authentication refused
- **GIVEN** the AD FS profile
- **WHEN** `web` sends a wrong secret to `/adfs/oauth2/token/`
- **THEN** the answer is 401 `invalid_client` with a description starting `MSIS9622: Client authentication failed.`

#### Scenario: AD FS device code as code
- **GIVEN** a device authorization from `/adfs/oauth2/devicecode`, approved by `alice`
- **WHEN** the client polls `/adfs/oauth2/token` with the device code in `code`
- **THEN** the answer is 200 with tokens

### Requirement: AD FS sign-out
`/adfs/oauth2/logout` SHALL end the session as `/logout` does, and MUST accept as `post_logout_redirect_uri` a registered post-logout redirect URI or a registered redirect URI of the client, exact match only.

#### Scenario: AD FS sign-out to a redirect URI
- **GIVEN** `alice` signed in to `web`, whose redirect URI is `http://localhost:3000/callback`
- **WHEN** the browser gets `/adfs/oauth2/logout` with that URI as `post_logout_redirect_uri` and the ID token as `id_token_hint`
- **THEN** the session ends and the browser is redirected to `http://localhost:3000/callback`

#### Scenario: AD FS sign-out to an unregistered URI
- **GIVEN** `alice` signed in to `web`
- **WHEN** the browser gets `/adfs/oauth2/logout` with `post_logout_redirect_uri=https://evil.test/`
- **THEN** the answer is not a redirect to `https://evil.test/`

### Requirement: AD FS SAML
Under the AD FS profile, `/adfs/ls/` SHALL take SAML AuthnRequests, LogoutRequests and LogoutResponses in the Redirect and POST bindings, with the same checks as IdPify's SAML endpoints; every SAML message and the metadata, also served at `/FederationMetadata/2007-06/FederationMetadata.xml`, MUST use the entity ID `http://{host}/adfs/services/trust`. Assertions MUST also carry AD FS's claim types for the UPN, name, email address, given name, surname, groups and roles.

#### Scenario: AD FS SAML sign-in
- **GIVEN** the AD FS profile and a service provider
- **WHEN** it sends an AuthnRequest to `/adfs/ls/` and `alice` signs in
- **THEN** the Response's Issuer is `http://{host}/adfs/services/trust` and the assertion has the attribute `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn` with `alice@{domain}`

#### Scenario: AD FS SAML tampered request
- **GIVEN** a service provider with "Require signed requests"
- **WHEN** it sends a Redirect AuthnRequest to `/adfs/ls/` with a tampered signature
- **THEN** the request is refused, as at `/saml/sso`

### Requirement: AD FS profile faults
The faults `adfs_access_issuer` and `adfs_no_upn` SHALL be offered only under the AD FS profile: `adfs_access_issuer` MUST give access tokens the ID token issuer as `iss`, and `adfs_no_upn` MUST leave `upn` out of ID and access tokens.

#### Scenario: AD FS access issuer fault
- **GIVEN** `web` with the fault `adfs_access_issuer`
- **WHEN** it redeems a code
- **THEN** the access token's `iss` is `{issuer}/adfs`

#### Scenario: AD FS no UPN fault
- **GIVEN** `web` with the fault `adfs_no_upn`
- **WHEN** it redeems a code for `openid allatclaims`
- **THEN** neither token carries `upn`

### Requirement: AD FS overview
The admin overview SHALL show the AD FS profile as "AD FS" with the ID token issuer, the access token issuer, the discovery URL and the federation metadata URL.

#### Scenario: AD FS overview rows
- **GIVEN** the AD FS profile
- **WHEN** the admin opens the overview
- **THEN** the Instance card shows "AD FS", and the page lists `http://{host}/adfs/services/trust` and the federation metadata URL

#### Scenario: AD FS overview without the profile
- **GIVEN** the profile `none`
- **WHEN** the admin opens the overview
- **THEN** the page lists no AD FS issuer

### Requirement: GitHub profile setting
The `emulate.profile` value `github` SHALL choose the GitHub profile. `emulate.github.expiring_tokens` MUST be optional and default to true. The GitHub faults MUST be accepted in the config file only with the profile.

#### Scenario: GitHub profile chosen
- **GIVEN** `"emulate": {"profile": "github"}`
- **WHEN** the configuration is loaded
- **THEN** the profile is `github` and expiring tokens are on

#### Scenario: GitHub fault outside the profile
- **GIVEN** a client with the fault `github_null_email` under the profile `none`
- **WHEN** the configuration is loaded
- **THEN** loading fails naming the fault and the profile it needs

### Requirement: GitHub token endpoint
Under the GitHub profile, `/login/oauth/authorize` and `POST /login/oauth/access_token` SHALL serve the code flow. The token answer MUST be form-encoded by default and JSON or XML when `Accept` asks, with `access_token` (starting `gho_`), `token_type` `bearer` and the scopes separated by commas, and no ID token. Errors MUST be answered with HTTP 200 and GitHub's `error`, `error_description` and `error_uri`. The endpoint MUST send no CORS headers.

#### Scenario: GitHub code flow
- **GIVEN** the GitHub profile
- **WHEN** `web` signs `alice` in for `read:user user:email` and redeems the code with `Accept: application/json`
- **THEN** the answer is 200 with an `access_token` starting `gho_`, `token_type` `bearer`, `scope` `read:user,user:email`, and no `id_token`

#### Scenario: GitHub form and XML answers
- **GIVEN** a code for `web`
- **WHEN** it is redeemed without `Accept`, and another with `Accept: application/xml`
- **THEN** the first answer is `application/x-www-form-urlencoded` with `access_token=gho_`, the second an `<OAuth>` document with `<access_token>`

#### Scenario: GitHub token errors
- **GIVEN** the GitHub profile
- **WHEN** `web` redeems a code with a wrong secret, then an unknown code
- **THEN** each answer is HTTP 200 with `error` `incorrect_client_credentials`, then `bad_verification_code`, each with GitHub's description and `error_uri`

### Requirement: GitHub tokens and refresh
With expiring tokens (the setting, or `offline_access` in the request) a GitHub token answer SHALL carry `expires_in` 28800, a `refresh_token` and `refresh_token_expires_in` 15897600, and a refresh MUST return a new pair and end the old access token; a refused refresh MUST be `bad_refresh_token`. Without expiring tokens the answer MUST have no `refresh_token` and no `expires_in`.

#### Scenario: GitHub refresh rotates
- **GIVEN** a GitHub token answer with a refresh token
- **WHEN** `web` refreshes it, then sends the same refresh token again
- **THEN** the first refresh answers a new access and refresh token and the old access token is refused at `/api/v3/user`; the second answers `bad_refresh_token`

#### Scenario: GitHub tokens that do not expire
- **GIVEN** `"expiring_tokens": false`
- **WHEN** `web` redeems a code for `read:user`
- **THEN** the answer has no `refresh_token` and no `expires_in`

### Requirement: GitHub REST user
`/api/v3/user` SHALL answer the token's user (`login`, a numeric `id`, `name`, `email` and GitHub's other fields) with `X-OAuth-Scopes`, taking `Authorization: Bearer` and `token`. `/api/v3/user/emails` MUST answer the user's addresses with `email`, `primary`, `verified` and `visibility` for a token with `user:email` or `user`, and 404 otherwise. An unknown, expired or sender-constrained (DPoP or certificate-bound) token MUST get 401 with `{"message": "Bad credentials"}`.

#### Scenario: GitHub user endpoint
- **GIVEN** a GitHub access token of `alice` for `read:user user:email`
- **WHEN** it is sent as `token <value>` to `/api/v3/user` and as `Bearer` to `/api/v3/user/emails`
- **THEN** `/user` answers `login` `alice` and a numeric `id` with `X-OAuth-Scopes: read:user, user:email`, and `/user/emails` one primary, verified address

#### Scenario: GitHub user endpoint refusals
- **GIVEN** a GitHub access token for `read:user` only, and a made-up token
- **WHEN** the first is sent to `/api/v3/user/emails` and the second to `/api/v3/user`
- **THEN** the first gets 404, the second 401 with `message` `Bad credentials`

#### Scenario: GitHub user endpoint refuses a bound token
- **GIVEN** an access token bound to a DPoP key at IdPify's own `/token`
- **WHEN** it is sent as `Bearer` to `/api/v3/user`
- **THEN** the answer is 401 with `message` `Bad credentials`

### Requirement: GitHub authorization
GitHub's authorization path SHALL take `login` as the sign-in hint, accept PKCE with S256 only (refusing `plain`), match a loopback redirect URI on any port, and answer a cancelled sign-in with `error=access_denied`, `The user has denied your application access.` and GitHub's `error_uri`.

#### Scenario: GitHub PKCE
- **GIVEN** the GitHub profile
- **WHEN** `web` asks with `code_challenge_method=plain`, and with S256 and then redeems the code without the verifier
- **THEN** the first is refused, and the redemption answers `bad_verification_code`

#### Scenario: GitHub cancelled sign-in
- **GIVEN** a sign-in started at `/login/oauth/authorize`
- **WHEN** the user cancels it
- **THEN** the app's redirect URI gets `error=access_denied` with GitHub's description and the request's `state`

### Requirement: GitHub device flow
`POST /login/device/code` SHALL answer `device_code`, `user_code` (eight characters with a hyphen), `verification_uri`, `expires_in` and `interval`, form-encoded by default or JSON by `Accept`. Polling at `/login/oauth/access_token` MUST answer with HTTP 200 and `authorization_pending`, `slow_down` with the new `interval`, `expired_token`, `access_denied` or `incorrect_device_code`.

#### Scenario: GitHub device flow
- **GIVEN** the GitHub profile with the device flow on
- **WHEN** `cli` asks for a device code with `Accept: application/json`, polls, and polls again after `alice` approves
- **THEN** the first poll is 200 `authorization_pending`, the second 200 with a `gho_` token

#### Scenario: GitHub device code unknown
- **GIVEN** the GitHub profile with the device flow on
- **WHEN** `cli` polls with a made-up device code
- **THEN** the answer is 200 `incorrect_device_code`

### Requirement: GitHub profile faults
The faults `github_null_email` and `github_unverified_email` SHALL be offered only under the GitHub profile: the first MUST make `/api/v3/user` answer `email` null, the second MUST make `/api/v3/user/emails` answer the primary address with `verified` false.

#### Scenario: GitHub email faults
- **GIVEN** `web` with the fault `github_null_email`, then with `github_unverified_email`
- **WHEN** its token is sent to `/api/v3/user`, then to `/api/v3/user/emails`
- **THEN** `email` is null, then the primary address has `verified` false

#### Scenario: GitHub email faults leave other clients
- **GIVEN** `web` with the fault `github_null_email` and `other` without a fault
- **WHEN** `other`'s token is sent to `/api/v3/user`
- **THEN** `email` is the user's address

### Requirement: GitHub overview
The admin overview SHALL show the GitHub profile as "GitHub" with the OAuth base URL and the API base URL.

#### Scenario: GitHub overview rows
- **GIVEN** the GitHub profile
- **WHEN** the admin opens the overview
- **THEN** the Instance card shows "GitHub" and the page lists `{issuer}/api/v3`

#### Scenario: GitHub paths absent without the profile
- **GIVEN** the profile `none`
- **WHEN** `/api/v3/user` is fetched
- **THEN** the answer is 404

### Requirement: Toolkit sign-ins are ordered with revocations
The Firebase Identity Toolkit's sign-in, second-factor finalize and sign-up SHALL make their tokens under the same ordering as token requests, reading the user again when they do: a disable, a delete or a revocation of all of the user's sessions that happens while the tokens are being made MUST either come after them, and then end the refresh token, or come before them, and then the answer MUST be the error for that state with no tokens.

#### Scenario: Toolkit sign-in racing a disable
- **GIVEN** the Firebase profile with toolkit client `web`, and `alice` disabled after her password was checked but before her tokens are made
- **WHEN** the sign-in answers
- **THEN** the answer is 400 `USER_DISABLED` with no `idToken` or `refreshToken`

### Requirement: The test API's password change revokes as an administrator's
Under the Entra profile, a password set through `PATCH /test/users/{username}` MUST revoke the user's public clients' refresh tokens as an administrator setting it on the admin form does.

#### Scenario: Test API sets the password
- **GIVEN** Entra tenant ID `T`, and refresh tokens for `alice` of public client `cli` from a password sign-in, of public client `cli2` from a passkey sign-in, and of confidential client `web`
- **WHEN** the test API sets `alice`'s password
- **THEN** the tokens of `cli` and `cli2` get 400 `invalid_grant` with `AADSTS50173`, and `web`'s refreshes with 200

### Requirement: An Entra refresh adds no scope outside the grant
Under the Entra profile, a refresh that names a scope which is neither an OIDC scope nor an API's scope MUST be refused with 400 `invalid_grant` and `AADSTS65001` unless the original grant has that scope.

#### Scenario: Scope outside the grant at refresh
- **GIVEN** Entra tenant ID `T` and a refresh token of `web` for `openid offline_access`
- **WHEN** `web` refreshes it at `/T/oauth2/v2.0/token` with `scope` `openid custom.scope`
- **THEN** the answer is 400 `invalid_grant` with `error_codes` `[65001]`, and a refresh with `openid offline_access` answers 200
