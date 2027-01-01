# Emulation profiles

How to test an app built for Entra ID, Amazon Cognito, Okta, Auth0, Google Sign-In, Firebase Authentication, a Keycloak realm, Sign in with Apple, Azure AD B2C, AD FS or GitHub against IdPify.

- [Loopback redirect URIs](#loopback-redirect-uris)
- [Account picker (Entra and Google)](#account-picker-entra-and-google)
- [Replacing Entra ID](#replacing-entra-id)
  - [Entra External ID tenants](#entra-external-id-tenants)
- [Replacing Amazon Cognito](#replacing-amazon-cognito)
- [Replacing Okta](#replacing-okta)
- [Replacing Auth0](#replacing-auth0)
- [Replacing Google Sign-In](#replacing-google-sign-in)
- [Replacing Firebase Authentication](#replacing-firebase-authentication)
- [Replacing Keycloak](#replacing-keycloak)
- [Replacing Sign in with Apple](#replacing-sign-in-with-apple)
- [Replacing Azure AD B2C](#replacing-azure-ad-b2c)
- [Replacing AD FS](#replacing-ad-fs)
- [Replacing GitHub](#replacing-github)

An emulation profile makes IdPify present the protocol surface of a hosted identity provider: its issuer, endpoint paths, discovery documents, claims and SAML attribute names. An app built against that provider can then be tested without changing its configuration beyond the host. This is compatibility with the provider's protocols for testing; IdPify is not affiliated with any provider, and shows no provider branding. Provider and product names are trademarks of their owners and are used only to say what is emulated.

```json
"emulate": {
  "profile": "entra",
  "entra": {"tenant_id": "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"}
}
```

- **The profiles:** `none` (the default, also when `profile` is empty or the block is left out), `entra` ([Replacing Entra ID](#replacing-entra-id)), `cognito` ([Replacing Amazon Cognito](#replacing-amazon-cognito)), `okta` ([Replacing Okta](#replacing-okta)), `auth0` ([Replacing Auth0](#replacing-auth0)), `google` ([Replacing Google Sign-In](#replacing-google-sign-in)), `firebase` ([Replacing Firebase Authentication](#replacing-firebase-authentication)), `keycloak` ([Replacing Keycloak](#replacing-keycloak)), `apple` ([Replacing Sign in with Apple](#replacing-sign-in-with-apple)), `b2c` ([Replacing Azure AD B2C](#replacing-azure-ad-b2c)), `adfs` ([Replacing AD FS](#replacing-ad-fs)) and `github` ([Replacing GitHub](#replacing-github)). Each profile's settings are an object under `emulate` named after it. They are checked when the file is loaded, even for a profile that is not chosen, and a chosen profile without its required settings stops the server with a message naming the setting.
- **IdPify's own endpoints stay:** the web UI, `/static/`, the test API, SAML and the root OIDC endpoints work as without a profile, except the root paths a profile presents as its provider's (Google's `/token`, `/revoke` and discovery; root discovery under the Auth0 and Apple profiles and Okta's `org` server). A profile's endpoints are extra paths next to them, and tokens from either are the same.
- **The provider's paths offer only what the provider offers:** there, a grant the provider lacks is refused with the provider's error, discovery leaves out what it lacks, and a DPoP proof is ignored (tokens stay `Bearer`) where it has no DPoP, so an app set up to use something its provider doesn't have fails in tests as it would in production. IdPify's other root paths and the test API keep every feature on purpose: to use the password grant, CIBA or token exchange under any profile, send it to `/token` (its tokens carry the profile's issuer and claims) or use `/test/token`. Faults work everywhere. Where a provider doesn't document its error text, the error code follows RFC 6749 and the description is IdPify's; don't test for it.

| Profile | The provider's token path refuses | Its discovery leaves out | DPoP proofs |
|---|---|---|---|
| `entra` | RFC 8693 token exchange and CIBA: 400 `unsupported_grant_type` in Entra's shape (`AADSTS70003: …`, `error_codes` `[70003]`, `timestamp`, `trace_id`, `correlation_id`) | `grant_types_supported` (Entra's has none), introspection, revocation, registration, PAR, CIBA, DPoP | ignored |
| `cognito` | at `/oauth2/token`, anything but `authorization_code`, `refresh_token` and `client_credentials`: 400 `{"error":"unsupported_grant_type"}` and nothing else | the other grant types, introspection, registration, PAR, device authorization, CIBA, DPoP | ignored |
| `okta` | on-behalf-of (400 `invalid_grant`), and RFC 8693 asking for `offline_access` or an OpenID Connect scope (400 `invalid_scope`) | the `jwt-bearer` grant type | as at `/token` |
| `auth0` | at `/oauth/token`, on-behalf-of and RFC 8693 with a `urn:ietf:` `subject_token_type` (Auth0 reserves them): 400 `invalid_request` | both exchange grant types, introspection, registration | as at `/token` |
| `google` | at `/token`, client credentials, the password grant, CIBA, RFC 8693 and on-behalf-of: 400 `unsupported_grant_type` | the other grant types, introspection, registration, PAR, CIBA, DPoP | ignored |
| `firebase` | nothing: Firebase has no OAuth server of its own, so IdPify's flows issue its tokens | nothing | as at `/token` |
| `keycloak` | on-behalf-of and any other grant Keycloak lacks: 400 `unsupported_grant_type` `Unsupported grant_type` | the `jwt-bearer` grant type | as at `/token` |
| `apple` | at `/auth/token`, anything but `authorization_code` and `refresh_token`: 400 `{"error":"unsupported_grant_type"}` and nothing else | Apple's document lists its own members only: no grant types, userinfo, introspection, registration, PAR, device authorization, CIBA or DPoP | ignored |
| `b2c` | at a policy's token path, anything but `authorization_code`, `refresh_token` and `client_credentials`: 400 `unsupported_grant_type` with `AADB2C90086` | the other grant types, userinfo, introspection, revocation, registration, PAR, DPoP | ignored |
| `adfs` | at `/adfs/oauth2/token`, anything but `authorization_code`, `refresh_token`, `client_credentials`, `password`, the device code and on-behalf-of: 400 `unsupported_grant_type` | the other grant types, introspection, revocation, registration, PAR, DPoP | ignored |
| `github` | at `/login/oauth/access_token`, anything but the code, refresh and device code grants: HTTP 200 `unsupported_grant_type` | every other grant type, ID tokens, discovery, keys, userinfo, introspection, revocation, registration, PAR, DPoP | ignored |

- **Mutual TLS:** only the Keycloak realm's paths offer [mutual TLS](oidc.md#mutual-tls) client authentication and certificate-bound tokens. The other providers' paths refuse a `tls_client_auth` or `self_signed_tls_client_auth` client with 401 `invalid_client` and a client with `tls_client_certificate_bound_access_tokens` with 400 `invalid_request`, and their discovery lists neither (Entra, Cognito, Google, Firebase, Apple, B2C, AD FS and GitHub have no mTLS here; Okta and Auth0 offer it at a separate host IdPify does not emulate).
- **Upgrading:** earlier versions accepted every grant at a profile's token path and listed every feature in its discovery. A test that used a grant from the table there now gets the provider's error: send it to `/token` instead, or, under the Google profile, where `/token` is Google's, get its tokens from `/test/token`.
- **One profile per server.** A server has one OIDC issuer, and the profile decides it. To test an app that signs in through two providers, run two instances, each with its own small config file:

```yaml
services:
  idp-entra:            # in_memory, issuer http://idp-entra:8080, emulate.profile "entra"
    image: ghcr.io/mortenskou/idpify:latest
    volumes: ["./idp-entra.json:/idp/config.json:ro"]
  idp-plain:            # in_memory, issuer http://idp-plain:8080, no profile
    image: ghcr.io/mortenskou/idpify:latest
    volumes: ["./idp-plain.json:/idp/config.json:ro"]
```

- **Switching per pipeline job:** `profile` is a plain string, so one file can serve every provider a pipeline tests: `"profile": "${IDPIFY_PROFILE:-none}"`, with each profile's settings filled in, and `IDPIFY_PROFILE=entra` in the job that needs it.
- **Seeing it:** the admin overview shows the profile in its Instance card, and the startup log line has `profile=<name>`.
- **Revoking all of a user's sessions** (the admin page's **Revoke all sessions**, the account page's **Sign out everywhere**, [`POST /test/users/{username}/revoke-sessions`](test-api.md)) does the same under every profile: every session of the user ends, every refresh token issued to the user is revoked for good (also after the user is disabled and enabled again, and after a restart with persisted sessions), and the user's opaque access tokens are removed. That is what Entra's "Revoke sessions", Okta's "Clear user sessions" with `oauthTokens=true`, Auth0's deletion of a user's sessions and refresh tokens, Google's sign-out with the deletion of the user's tokens, Cognito's `AdminUserGlobalSignOut` and Firebase's `revokeRefreshTokens` do in their strongest form. A refresh then gets `AADSTS50173` at the Entra token paths and `TOKEN_EXPIRED` at the Firebase Secure Token path. Deliberate differences, so that one action signs a user out everywhere: under the Cognito profile the browser session ends too (`AdminUserGlobalSignOut` leaves the managed-login cookie; use `/logout` for that), and under the Auth0 profile opaque access tokens are removed, which Auth0 does not document. JWT access tokens and ID tokens stay valid until they expire under every profile, also under Okta and Cognito, whose own endpoints would refuse a revoked access token.

## Loopback redirect URIs

At IdPify's own paths a registered `http` redirect URI on `127.0.0.1` or `[::1]` matches the same URI with any port, as RFC 8252 requires ([Redirect URIs](oidc.md#redirect-uris)). At a provider's authorization paths the provider's rule applies instead, so a desktop or command-line app meets the same answer as in production:

| Profile | A redirect URI with another port |
|---|---|
| `entra` | matches for `http://localhost`, `http://127.0.0.1` and `http://[::1]`, as Entra ignores the port of loopback redirect URIs |
| `google` | matches for `http://127.0.0.1` and `http://[::1]`, as for Google's desktop clients |
| `okta`, `auth0`, `cognito` | is refused: register the port the app uses. Under the Auth0 profile this applies at `/authorize`, which is Auth0's path |
| `keycloak` | matches for `http://localhost`, `http://127.0.0.1` and `http://[::1]` registered without a port, as in Keycloak; a URI registered with a port matches only that port |

Scheme, host, path and query always match exactly. Under every profile but Auth0, IdPify's own `/authorize` keeps the RFC 8252 rule.

## Account picker (Entra and Google)

Entra ID ("Pick an account") and Google ("Choose an account") keep several accounts signed in in one browser and let the user pick one. Under those two profiles IdPify does the same, so you can test an app that sends `prompt=select_account`, and one that must notice that the user who comes back is not the one it had before (a different `sub`).

- **Several accounts:** signing in as another user, for example with `prompt=login`, adds an account; the earlier one stays signed in. A browser keeps up to 10 accounts.
- **The picker page** is shown at the authorization endpoint when the request has `prompt=select_account` (also with one account), or when the browser has two or more accounts and the request names none. It lists the accounts and "Use another account", which opens the sign-in page. The picked account then goes through the usual rules: `max_age`, step-up to a second factor, consent.
- **`login_hint`** naming one of the browser's accounts (username or email address, any letter case; for Google also the `sub`) picks it without the page. A hint naming another user opens the sign-in page for that user.
- **`prompt=none`** when the page would be needed answers `error=account_selection_required`.
- **Sign-out** ends one account: the one the `id_token_hint` (by its `sid`) or the `logout_hint` (username or email address) names when it is signed in in this browser. Without such a hint, Entra asks: with two or more accounts the sign-out shows "Pick an account" ("Which account do you want to sign out of?"), and the picked account is signed out before the sign-out goes on to its `post_logout_redirect_uri`. Google, and Entra with one account, sign out the active account. The browser's other accounts stay signed in, and the most recent of them becomes the active one, so a next request without a hint signs in with it.
- **Signed-out accounts (Entra):** an account signed out in a browser stays on its picker marked "Signed out". Picking it opens the sign-in page with the username filled in. Such accounts bring up the picker only when the browser has no signed-in account (a remaining signed-in account keeps signing in without a page), and `prompt=none` then answers `login_required`. Signing in as that user removes the mark.
- **`hd` (Google):** `hd=example.com` limits the chooser, and `login_hint`, to the browser's accounts whose `hd` claim is that domain (`hd=*`: any account with a hosted domain); with none, the sign-in page opens. As Google says, the app must still check the ID token's `hd` claim, which the `google_wrong_hd` fault breaks.
- SAML, the device flow and CIBA use the active account and never show the picker. Without these profiles a browser has one account, and `prompt=select_account` is accepted and ignored.

Not emulated: Google's "Sign out of all accounts" (a button on Google's own pages; no app can call it), signed-out accounts on Google's chooser, and Entra's `domain_hint` (it chooses a federated provider, and IdPify has none; the parameter is accepted and ignored).

## Replacing Entra ID

Choose the Entra profile with a tenant ID (your real tenant ID, or any GUID for tests), and an app configured for Microsoft Entra ID can use IdPify with the same kind of settings. This is compatibility with Entra ID's OIDC and SAML protocol surface for testing; IdPify is not affiliated with Microsoft.

```json
"emulate": {"profile": "entra", "entra": {"tenant_id": "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"}}
```

The earlier form, `"entra": {"tenant_id": "…"}`, still works the same way. It is deprecated: the server logs a warning at start, and it will be removed in the next major version. It can't be combined with the `emulate` block, so move the tenant ID rather than copying it.

- **Issuer:** `{issuer}/{tenant_id}/v2.0` in every OIDC token and in discovery. The SAML entity ID stays `{issuer}`.
- **Authority:** `{issuer}/{tenant_id}`, or `{issuer}/common` / `{issuer}/organizations` for multi-tenant apps. Under each, as in Entra: `/v2.0/.well-known/openid-configuration`, `/oauth2/v2.0/authorize`, `/oauth2/v2.0/token`, `/oauth2/v2.0/logout` and `/discovery/v2.0/keys`, and `/oauth2/v2.0/devicecode` with the [device flow](oidc.md#device-flow) on. The `common` and `organizations` discovery documents carry Entra's issuer template `{issuer}/{tenantid}/v2.0`. The root endpoints keep working. The admin overview shows the authority.
- **Claims:** ID tokens, access tokens and userinfo carry `oid` and `tid`; tokens carry `ver: "2.0"`. App-only tokens (`client_credentials`) carry `idtyp: "app"` and an `oid` for the client. `oid` is the user's ID when that is a GUID, otherwise a GUID derived from it (RFC 9562 version 5 in the tenant's namespace). Set `users[].id`, ideally to a GUID, for an `oid` that never changes.
- **App roles:** give the user a custom claim `"roles": ["Admin"]`. It appears as `roles` in tokens, as Entra's app roles do.
- **Refresh tokens** behave as Entra's, at the tenant and the root token endpoints:
  - **Not tied to one API.** A refresh may name another API in `scope` (MSAL's `acquire_token_silent` for a second API does) and gets an access token for it; when it names several, for the first. A client that [asks for consent](oidc.md#consent) gets only APIs the user agreed to, others `invalid_grant` `AADSTS65001`. OIDC scopes, `offline_access` and any other scope that names no API must be in the original grant (`AADSTS65001` otherwise). A refresh without `scope` gets the original API, and the new refresh token keeps the original grant.
  - **Not used up.** Each refresh returns a new refresh token, and the one used keeps working until it expires or is revoked.
  - **Lifetimes.** 90 days from each refresh token's own issue when `tokens.refresh_token_ttl` is not set (a set value applies as usual), `AADSTS700082` after. A code redeemed with an `Origin` header (Entra allows that only for single-page-app redirect URIs) gives refresh tokens that end 24 hours after that redemption, or sooner with a shorter `refresh_token_ttl`, through every refresh (`AADSTS700084` after): the app must sign in again.
  - **Revocation.** When a user changes their own password on the account page, their public clients' refresh tokens from password sign-ins are revoked; when an administrator sets it (the admin form or [`PATCH /test/users/{username}`](test-api.md)), or a start applies a new password from the configuration file (the `admin` block, or a user with `seed_mode: "overwrite"`, with [`sessions.persist`](configuration.md#sessions-across-restarts)), all their public clients' refresh tokens are. Confidential clients' refresh tokens stay valid, and signing out revokes none. A revoked one gets `AADSTS50173`. Withdrawing consent and deleting the user end refresh tokens as under every profile; disabling the user only suspends them until the user is enabled again. **Revoke all sessions** on the user's admin page (Entra's "Revoke sessions", `revokeSignInSessions`) revokes them all for good, and **Sign out everywhere** on the account page does the same for the signed-in user; a refresh then gets `AADSTS50173`.
  - **Errors.** A refused refresh at the tenant token endpoints has Entra's body: `error_description` starting `AADSTS<code>: ` and ending with the trace, correlation and timestamp lines, `error_codes`, `timestamp`, `trace_id` and `correlation_id`. Besides the codes above: `9002313` for an unknown refresh token, `70000` for another client's, `50057` for a disabled user and `50034` for a deleted one; a refresh token of a disabled user works again once the user is enabled, as in Entra, where revoking it is a separate "Revoke sessions" step (Entra's reference names these conditions but not which code a refresh returns, so don't build on the numbers). The root `/token` keeps IdPify's error body.
- **SAML:** assertions also carry Entra's attribute names: `http://schemas.microsoft.com/identity/claims/objectidentifier`, `…/tenantid`, `…/displayname`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` (the username), `…/emailaddress`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and `…/role` (from the `roles` claim).
- **Too many groups (overage):** above Entra's limits a token or assertion carries a pointer to Microsoft Graph instead of the groups, as Entra does. An app that reads only `groups` then treats the user as having none: check for the pointer and call Microsoft Graph.
  - ID tokens from the token endpoint, over 200 groups: no `groups`, and `"_claim_names": {"groups": "src1"}` with `"_claim_sources": {"src1": {"endpoint": "https://graph.windows.net/{tenant_id}/users/{oid}/getMemberObjects"}}`.
  - ID tokens returned by the authorization endpoint (implicit and hybrid responses, which travel in the URL), over 5 groups: no `groups`, and `"hasgroups": true`.
  - SAML assertions, over 150 groups: no `…/claims/groups` attribute, and `http://schemas.microsoft.com/claims/groups.link` with the same URL. IdPify's own `groups` attribute stays.
  - The URL is the Azure AD Graph form real Entra tokens carry. IdPify does not answer it; as Microsoft advises, treat the claim as a marker and call `https://graph.microsoft.com/v1.0/users/{oid}/getMemberObjects` (or `transitiveMemberOf`) yourself.
- **Faults:** `entra_groups_overage` gives the overage form for every user with at least one group (the pointer from the token endpoint, `hasgroups` from the authorization endpoint), so a test needs no user with 201 groups. It is accepted in the config file and on the admin form only with the profile.

Library settings (MSAL for Python is checked against IdPify; the others follow their documentation):

| Library | Settings |
|---|---|
| MSAL for Python | `authority="https://idp.test/{tenant_id}"`, `validate_authority=False`. MSAL requires an https authority: see [HTTPS in CI](ci.md#https-in-ci). Client credentials, the password grant, the device flow, on-behalf-of and refreshing an on-behalf-of token are checked, and MSAL 1.40.0 reads the tenant endpoint's refusal of RFC 8693 token exchange (`error` `unsupported_grant_type`, `error_codes` `[70003]`). The refresh-token rules are checked with MSAL 1.40.0 too: after a code for `api://api-b/read`, `acquire_token_silent` for `api://api-c/read` gets a token with `aud` `api-c` from the cached refresh token, without a browser; the first refresh token still works with `acquire_token_by_refresh_token` after it was used; the confidential client's silent acquisition still works after the user changed her password; and a disabled user's error carries `error_codes` `[50057]`. The single-page-app lifetime is checked by IdPify's own tests only. |
| MSAL.js | `authority: "https://idp.test/{tenant_id}"`, `knownAuthorities: ["idp.test"]`. |
| Microsoft.Identity.Web | `"Instance": "https://idp.test/"`, `"TenantId": "{tenant_id}"`, `"ClientId"`, `"ClientSecret"`. |

- **User realm:** MSAL's password flow first asks `/common/userrealm/{username}`. IdPify answers `"account_type": "Managed"` for every name, so MSAL goes on to the token endpoint.

Differences from Entra ID: `sub` is the same for every app (Entra's differs per app); an API's App ID URI is always `api://<client_id>`, and there are no pre-authorized client applications (see [APIs and token exchange](oidc.md#apis-and-token-exchange)); there are no v1.0 endpoints, WS-Federation metadata or Microsoft Graph; groups are names, not object IDs.

Example: [`examples/emulate-entra-msal-python`](../examples/emulate-entra-msal-python/) (MSAL for Python), and [`examples/ci-azure-pipelines`](../examples/ci-azure-pipelines/) for a pipeline.

### Entra External ID tenants

An app built for Microsoft Entra External ID (an external tenant at `{tenant}.ciamlogin.com`) uses the Entra profile with `external_id`:

```json
"emulate": {"profile": "entra", "entra": {"tenant_id": "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", "external_id": true}}
```

Everything above applies, with what External ID tenants don't have left out: the `common` and `organizations` paths and `/common/userrealm/` answer 404, and the password grant (ROPC, which External ID does not support) is refused at the tenant token path with `AADSTS70003`; `/token` still takes it for tests. The overview shows "Entra External ID". MSAL's authority is `https://idp.test/{tenant_id}` as above, in place of `https://{tenant}.ciamlogin.com/`. Not emulated: native authentication, and the `{tenant}.ciamlogin.com` host itself (IdPify's issuer host stands for it).

## Replacing Amazon Cognito

Choose the Cognito profile with a user pool ID (your real pool's, or any ID of the same shape), and an app configured for a Cognito user pool can use IdPify with the same settings apart from host names. This is compatibility with Cognito's OIDC protocol surface for testing; IdPify is not affiliated with Amazon Web Services.

```json
"emulate": {"profile": "cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}
```

- **Issuer:** `{issuer}/{user_pool_id}` in every OIDC token and in discovery. With `"issuer": "https://cognito-idp.us-east-1.amazonaws.com"` (and that host name pointed at IdPify in the test network) `iss` is exactly the real pool's. The SAML entity ID stays `{issuer}`.
- **Pool paths:** discovery at `/{user_pool_id}/.well-known/openid-configuration` and the keys at `/{user_pool_id}/.well-known/jwks.json`. The discovery document lists the managed-login endpoints and no `end_session_endpoint`.
- **Managed-login (hosted UI) endpoints**, at the root of the host as on a user pool domain: `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userInfo` and `/oauth2/revoke`. IdPify's own sign-in page is used, and the root endpoints keep working. The admin overview shows the pool issuer and discovery URL.
- **Sign-out:** `/logout?client_id=web&logout_uri=https://app.example/bye` signs out and goes to `logout_uri`, which must be one of the client's `post_logout_redirect_uris` exactly. `/logout?client_id=web&redirect_uri=…&response_type=code&scope=…&state=…` signs out and starts a new sign-in. Standard `post_logout_redirect_uri` works as without a profile.
- **Tokens:** ID tokens carry `token_use: "id"`, `cognito:username`, `cognito:groups` (when the user has groups), `origin_jti` and `event_id`. Access tokens carry `token_use: "access"`, `client_id`, `username`, `cognito:groups`, `scope`, `version: 2`, and no `aud`. App-only tokens (`client_credentials`) have `sub` and `client_id` set to the client. IdPify's own claims (`amr`, `acr`, `sid`, `azp`) stay.
- **`sub` is a UUID:** the user's ID in lower case when it is a UUID, otherwise a UUID derived from the pool issuer and the ID (RFC 9562 version 5), the same on every start. Set `users[].id`, ideally to a UUID, for a `sub` that never changes.
- **Attributes:** `scope=openid` alone gives every attribute (email and name included); adding `profile`, `email` or `phone` narrows them. Userinfo has `username` and `email_verified` as the string `"true"`, as Cognito sends it. For custom attributes, name the claim with Cognito's prefix, `"claims": {"custom:department": "sales"}`; values of `custom:` claims are always strings.
- **Resource servers:** an [API](oidc.md#apis-and-token-exchange) is a resource server, and its scopes are `{api_client_id}/{name}`. Access tokens keep every scope asked for, such as `openid email orders/read`, and `phone` and `aws.cognito.signin.user.admin` may be asked for next to them.
- **Refresh tokens without `offline_access`:** Cognito has no such scope, so every sign-in through the code grant (and the password and device grants) gets a refresh token whatever the scope. Client credentials still get none.
- **Refresh tokens do not rotate:** a refresh gives new ID and access tokens and no new refresh token, and the refresh token stays valid, as with Cognito's default. `/oauth2/revoke` revokes refresh tokens and answers 400 `unsupported_token_type` for an access or ID token. The root `/revoke` is unchanged.
- **Faults:** `cognito_wrong_token_use` swaps `token_use` (the ID token says `access`, the access token `id`), with valid signatures, to check that the app checks it. `wrong_audience` also puts a wrong `client_id` in access tokens. The fault is accepted in the config file only with the profile; a client saved with it in the admin UI keeps it after a profile switch, where it does nothing and the client page says so.

Settings (generic OIDC with PKCE, the managed-login endpoints, the CognitoJwtVerifier checks, refresh, revocation and logout are checked against IdPify with Python's `requests` and PyJWT; the others follow their documentation):

| Library or service | Settings |
|---|---|
| Generic OIDC libraries | Issuer or discovery URL `https://idp.test/{user_pool_id}`. |
| `aws-jwt-verify` | `CognitoJwtVerifier.create({userPoolId, tokenUse, clientId})` builds the issuer `https://cognito-idp.{region}.amazonaws.com/{user_pool_id}` itself and can't be pointed elsewhere. Either set IdPify's `issuer` to `https://cognito-idp.{region}.amazonaws.com`, give IdPify that host name in the test network (a Docker network alias or `/etc/hosts`) and trust its certificate ([HTTPS in CI](ci.md#https-in-ci)), or keep that issuer and load the keys yourself with `verifier.cacheJwks(jwks)`, fetched from `/{user_pool_id}/.well-known/jwks.json`. The generic `JwtVerifier.create({issuer, jwksUri, audience: null})` takes any issuer. |
| API Gateway JWT authorizer | Issuer `{issuer}/{user_pool_id}`, audience the app client ID: API Gateway reads `client_id` when an access token has no `aud`. The issuer must be reachable from AWS over https. |
| Application Load Balancer | The generic `authenticate-oidc` action (not `authenticate-cognito`) with the issuer, `/oauth2/authorize`, `/oauth2/token` and `/oauth2/userInfo`. |
| Amplify (hosted-UI sign-in) | `oauth.domain` is IdPify's host (Amplify uses https), with the pool ID and app client ID as for the real pool. |

Not emulated: Cognito's own user pool API (`InitiateAuth`, SRP, `GetUser`, `AdminCreateUser`, …), so Amplify's own sign-in screens and `fetchUserAttributes` don't work, and nor does a token refresh through `InitiateAuth`; identity pools and AWS credentials; Lambda triggers; Cognito's login pages and branding (`/login` is IdPify's); federation through Cognito (`identities`, `/oauth2/idpresponse`, `/saml2/*`; `identity_provider` and `idp_identifier` are ignored); `resource` binding; revoking access tokens with their refresh token; Cognito's `acr`/`amr` level URNs; and Cognito's exact error texts. IdPify is also more permissive: `plain` PKCE, http callback URLs and OIDC scopes in client credentials are accepted.

Example: [`examples/emulate-cognito-aws-jwt-verify`](../examples/emulate-cognito-aws-jwt-verify/) (`aws-jwt-verify` with the real pool issuer on a network alias).

## Replacing Okta

Choose the Okta profile, and an app or API configured for an Okta authorization server can use IdPify with IdPify's address in place of the Okta domain. This is compatibility with Okta's OIDC and OAuth 2.0 protocol surface for testing; IdPify is not affiliated with Okta.

```json
"emulate": {"profile": "okta", "okta": {"authorization_server": "default", "audience": "api://default", "groups_filter": ".*"}}
```

All three settings are optional; `"emulate": {"profile": "okta"}` is the `default` authorization server with Okta's defaults. The Okta domain is IdPify's `issuer`; there is no separate domain setting.

- **Issuer:** `{issuer}/oauth2/{authorization_server}` in every OIDC token, such as `https://idp.test/oauth2/default`. With `"authorization_server": "org"` it is `{issuer}` itself, as for Okta's org authorization server. One authorization server per server: to test an app that uses two, run two instances. The SAML entity ID stays `{issuer}`.
- **Endpoints**, under `{issuer}/oauth2/{authorization_server}/v1/` (`{issuer}/oauth2/v1/` for `org`): `authorize`, `token`, `userinfo`, `introspect`, `revoke`, `logout`, `keys` and `par`, and `device/authorize` with the [device flow](oidc.md#device-flow) on. Discovery at `/oauth2/{id}/.well-known/openid-configuration`, OAuth metadata at `/oauth2/{id}/.well-known/oauth-authorization-server` and `/.well-known/oauth-authorization-server/oauth2/{id}`; for `org`, the root discovery documents. [CIBA](oidc.md#ciba) and [registration](oidc.md#dynamic-client-registration) stay at their root endpoints, which the discovery documents list. The root endpoints keep working, and the admin overview shows the Okta issuer, discovery URL and audience. Browser apps get [CORS](oidc.md#browser-apps-cors) on these paths as on the root ones.
- **User and org IDs:** each user has an Okta user ID, `00u` and 17 letters and digits: the user's ID when it already has that form (`"id": "00uixa271s6x7qt8I0h7"`), otherwise one derived from it, the same on every start. The org ID (`idp` in ID tokens) is `00o…`, derived from the issuer.
- **ID tokens and userinfo:** `sub` is the Okta user ID; ID tokens also carry `ver: 1`, `idp` and a `jti` starting with `ID.`, and `aud` is the client ID.
- **Access tokens:** `aud` is the configured audience (`api://default`; the issuer for `org`), `cid` the client ID, `uid` the Okta user ID, `sub` the username (Okta lets an administrator change the subject; IdPify uses the username, as Okta's samples do), `scp` the granted scopes as an array, `ver: 1` and a `jti` starting with `AT.`. App-only tokens (`client_credentials`) have `sub` and `cid` set to the client and no `uid`. A scope that names an IdPify [API](oidc.md#apis-and-token-exchange) (`api://orders/read`) still makes that API the audience. `client_id` and `scope` stay, so introspection and IdPify's own checks keep working. Introspection adds `username`.
- **Groups:** with the `groups` scope, ID tokens, access tokens and userinfo carry `groups`: the user's groups whose whole name matches `groups_filter`, left out when none match. Under the profile, `profile` no longer brings groups.
- **Sign-out:** `/oauth2/{id}/v1/logout` needs `id_token_hint`, an ID token of this issuer (an expired one is fine) for the signed-in user, as Okta's does; without one, or with another, it answers 400 and the session stays. Then `post_logout_redirect_uri` (registered for the client) and `state` work as at the root. The root `/logout` is unchanged.
- **Refresh tokens:** only with `offline_access`, as in Okta ([Refresh tokens](oidc.md#refresh-tokens)).
- **Faults:** `okta_scp_string` writes the access token's `scp` as a space-separated string, the shape that turns `scp.includes("admin")` into a substring test in JavaScript; `okta_missing_groups` leaves `groups` out of the ID token, as Okta's thin ID tokens do, while the access token and userinfo keep them. `wrong_audience` replaces both audiences. The Okta faults are accepted in the config file and the admin form only with the profile; a client that has one keeps it after a profile switch, where it does nothing.

Settings (`okta-jwt-verifier` for Python, the code flow with PKCE, userinfo, introspection, revocation and sign-out are checked against IdPify; the others follow their documentation):

| Library | Settings |
|---|---|
| Okta Auth JS, okta-react, okta-angular | `issuer: "https://idp.test/oauth2/default"`, `clientId`, `redirectUri`. They fetch discovery from the issuer. |
| Okta Spring Boot starter | `okta.oauth2.issuer=https://idp.test/oauth2/default`, `okta.oauth2.audience=api://default` (the default), `okta.oauth2.client-id` and `client-secret`. |
| `@okta/jwt-verifier` (Node) | `new OktaJwtVerifier({issuer: "https://idp.test/oauth2/default"})`, then `verifyAccessToken(token, "api://default")` and `verifyIdToken(token, clientId, nonce)`. It refuses an http issuer unless `testing: {disableHttpsCheck: true}`. |
| `okta-jwt-verifier` (Python) | `AccessTokenVerifier(issuer="https://idp.test/oauth2/default", audience="api://default")` and `IDTokenVerifier(issuer=…, client_id=…, audience=…)`. It requires an https issuer: see [HTTPS in CI](ci.md#https-in-ci) (`REQUESTS_CA_BUNDLE` for a self-signed certificate). It reads the keys from `{issuer}/v1/keys` (`{issuer}/oauth2/v1/keys` for the org issuer). |
| Generic OIDC libraries | Issuer `https://idp.test/oauth2/default`. |

Not emulated: Okta's Management and Authentication APIs (`/api/v1/...`, including `/api/v1/sessions/me`), Identity Engine and the Sign-In Widget's embedded flows (`/idp/idx/...`, interaction codes), Okta Verify, hooks and Workflows, the direct authentication endpoints (`/v1/challenge`, `/v1/primary-authenticate`, `/v1/oob-authenticate`) and Okta's `/v1/bc/authorize` path (use the root [CIBA](oidc.md#ciba) endpoint); several authorization servers on one server; Okta's scope and claim administration (custom scopes pass through unchecked); Okta's error pages and `errorCode` bodies; Okta-as-SAML-IdP's per-app issuer and SSO URLs (SAML apps use IdPify's metadata). Without `post_logout_redirect_uri`, sign-out shows IdPify's signed-out page rather than a sign-in page.

Examples: [`examples/emulate-okta-jwt-verifier-python`](../examples/emulate-okta-jwt-verifier-python/), [`examples/emulate-okta-jwt-verifier-node`](../examples/emulate-okta-jwt-verifier-node/).

## Replacing Auth0

Choose the Auth0 profile, and an app or API configured for an Auth0 tenant can use IdPify with IdPify's host in place of the tenant domain. This is compatibility with Auth0's OIDC and OAuth 2.0 protocol surface for testing; IdPify is not affiliated with Auth0 or Okta.

```json
"issuer": "https://idp.test",
"emulate": {"profile": "auth0", "auth0": {
  "provider": "auth0",
  "default_audience": "https://api.example.com/",
  "allowed_logout_urls": ["https://portal.example.com/"],
  "groups_claim": "https://example.com/roles",
  "rbac": {"https://api.example.com/": {"add_permissions": true, "roles": {"admins": ["read:messages", "write:messages"], "readers": ["read:messages"]}}},
  "organization_names": true,
  "organizations": [{"id": "org_9ybsU1dN2dKfDkBi", "name": "acme", "members": ["alice"]}],
  "access_token_profiles": {"https://api.example.com/": "auth0"}
}},
"clients": [
  {"client_id": "https://api.example.com/", "client_secret": "api-secret", "redirect_uris": ["https://api.example.com/unused"], "api_scopes": ["read:messages", "write:messages"]},
  {"client_id": "web", "client_secret": "web-secret", "redirect_uris": ["https://app.example.com/callback"], "post_logout_redirect_uris": ["https://app.example.com/"]}
]
```

Every `emulate.auth0` setting is optional; `"emulate": {"profile": "auth0"}` works on its own. The tenant domain is the host of `issuer`, which must have no path under this profile (Auth0 SDKs take a bare domain). The SDKs build `https://` URLs from the domain, so run IdPify with TLS: `"tls": {"self_signed": true}` and the certificate trusted with `NODE_EXTRA_CA_CERTS` (Node) or `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE` (Python); see [HTTPS in CI](ci.md#https-in-ci).

- **Issuer:** `{issuer}/`, with Auth0's trailing slash, in every token and in root discovery, and every issuer check wants exactly that. The SAML entity ID stays `{issuer}`.
- **Paths:** `/oauth/token`, `/oauth/revoke`, `/oauth/par`, `/.well-known/jwks.json`, `/v2/logout` and `/oidc/logout`, and `/oauth/device/code` with the [device flow](oidc.md#device-flow) on. `/authorize`, `/userinfo` and `/.well-known/openid-configuration` are IdPify's own paths, and root discovery lists the Auth0 ones (`end_session_endpoint` is `/oidc/logout`). The root endpoints keep working. `/oauth/token`, `/oauth/revoke` and `/oauth/device/code` also take a JSON object of string values as the body, as several Auth0 SDKs send it.
- **APIs and `audience`:** an Auth0 API is an IdPify [API](oidc.md#apis-and-token-exchange): a client with `api_scopes`, whose client ID is the API identifier (`https://api.example.com/` is a fine client ID). `audience` at `/authorize`, the token endpoint (client credentials, password grant), `/oauth/device/code` and `/test/token` names it. The access token is then a JWT with `aud` the API, or `["<api>", "{issuer}/userinfo"]` when `openid` is granted, `azp` the client, and `scope` the OIDC scopes plus the requested scopes the API exposes; other scopes are dropped. Client credentials and the password grant with no API scope get all of the API's scopes. An `audience` that names no API gets `access_denied` "Service not found: …" (403 at the token endpoint). `default_audience` applies when a request names none. IdPify's own `api://<id>/<name>` scopes still work without `audience`; both together are `invalid_scope`.
- **Opaque access tokens:** with no API at all, a user's access token is an opaque string that only `/userinfo`, `/introspect` and `/revoke` (`/oauth/revoke`) accept, as Auth0's. `/test/reset` forgets them, and with [`sessions.persist`](configuration.md#sessions-across-restarts) they survive a restart. Under the profile, `/userinfo` refuses a JWT whose `aud` lacks `{issuer}/userinfo`. Client credentials need an API (`audience` or `default_audience`), else 403 `access_denied`.
- **Subjects:** a user's `sub` is `{provider}|{user id}` (`auth0|…`); set `users[].id` for a fixed one. App-only tokens have `sub` `{client_id}@clients`. Userinfo, introspection, token exchange and back-channel logout read that form back, and only that form.
- **Claims:** access tokens add `azp`, and `gty` (`client-credentials`, `password`, `refresh_token`) for those grants. With `profile`, ID tokens and userinfo add `nickname` (the username) and `updated_at` (last sign-in, else creation, as an ISO 8601 string); a `picture` custom claim passes through. `groups` is a restricted claim in Auth0 and is not sent; with `groups_claim` the groups go under that name. Custom claims named like Auth0's restricted claims (`roles`, `permissions`, `org_id`, `org_name`, `gty`, `act`, …) are dropped. Access tokens keep IdPify's own `client_id`, `jti`, `amr` and `sid`. ID tokens and userinfo never carry `jti`, a restricted claim in Auth0.
- **Access token profiles:** as in Auth0, each API has one. Under the default `auth0` profile JWT access tokens have the header `typ: JWT` with `azp` and `gty`; with `"access_token_profiles": {"<api>": "rfc9068"}` they have `typ: at+jwt` and neither `azp` nor `gty`, as Auth0's RFC 9068 profile. Tokens for no API (an app-only token without `audience`) follow the default. express-oauth2-jwt-bearer accepts both. As Auth0's ID tokens are `typ: JWT` too, IdPify tells an access token by its `jti`, which ID tokens never have.
- **Role-based access control:** with `rbac` for an API, a user's token gets only the requested API scopes that the user's groups grant (an empty list for a user in no role), and with `add_permissions` a `permissions` claim with everything the groups grant, in the API's order. RBAC applies to APIs configured in the file, and to users, also when the API is named with IdPify's API scopes (`api://<api>/...`) instead of `audience`; client credentials are not limited.
- **Organizations:** `organization` at `/authorize` names a configured organization by ID (or by name with `organization_names`); an unknown one is `invalid_request` before sign-in, and a user who is not a member gets `access_denied` after sign-in, with no code. ID and access tokens then carry `org_id` (and `org_name`), also after a refresh.
- **Sign-out:** `/v2/logout?client_id=web&returnTo=…` ends the session and returns to `returnTo`, which must be one of the client's `post_logout_redirect_uris` (the first of them when `returnTo` is left out); without `client_id`, `returnTo` must be in `allowed_logout_urls`. `/oidc/logout` (GET or POST) is `/logout` with Auth0's rules: a `client_id` that is not the `id_token_hint`'s `aud` gets 400 and the session stays, `logout_hint` and `federated` are accepted, and without a hint or `client_id` the URI must be in `allowed_logout_urls`. A URL that is not allowed signs out with a 400 page and no redirect. Back- and front-channel logout and SAML Single Logout run as for `/logout`.
- **Browser apps:** the Auth0 paths answer [CORS](oidc.md#browser-apps-cors) as the root endpoints they stand for; a client's callback URL origins are allowed, as in Auth0.
- **Silent authentication and popups (`response_mode=web_message`):** auth0-spa-js's `getTokenSilently` (without refresh tokens) loads `/authorize?…&prompt=none&response_mode=web_message` in a hidden iframe, and `loginWithPopup` uses the same mode in a popup. `/authorize` and `/oauth/par` accept the mode for every response type, and discovery lists it. The answer, success or error, is a small page that posts `{type: "authorization_response", response: {code, state, iss, …}}` to the window that opened it (popup), else the one that framed it (iframe). With `prompt=none` and no usable session the response is `login_required`, `interaction_required` or `consent_required`, with `state`, which the SDK reports as a signed-out user.
- **Target origin:** the message goes to exactly the origin of the request's redirect URI, never `*`, so a page on another origin that opens or frames the request receives nothing. As Auth0 wants that origin among the application's Allowed Web Origins, IdPify wants it in the client's `allowed_origins` (or `allow_any_origin`): the origin of a callback URL alone is enough for CORS but not here. Without it the request gets IdPify's error page naming the origin to add, and the SDK times out, as against Auth0. A redirect URI that is not `http` or `https` gets `invalid_request`.
- **Framing:** the web-message page is the only IdPify response that may be framed, and only by its target origin (`frame-ancestors` with that origin, no `X-Frame-Options`). The sign-in, second-factor and consent pages and every other response keep `frame-ancestors 'none'`, so an iframe can only ever show the answer to `prompt=none`; a request that needs the user shows nothing in a frame.
- **Session cookie:** with an `https` issuer the session cookie is `SameSite=None; Secure`, as Auth0's is, so silent authentication from an app on another site works in browsers that send third-party cookies to frames. Browsers that block or partition them (Safari, Firefox, and Chrome when the user turns them off) answer `login_required` from another site, as they do with Auth0; use refresh tokens there (`useRefreshTokens: true`), or run IdPify on the app's site. With an `http` issuer the cookie stays `SameSite=Lax` (a `SameSite=None` cookie must be `Secure`): silent authentication then works between pages of one site (two ports of `localhost`, subdomains of one test domain) and answers `login_required` from another site; the startup log and the admin overview say so. Every form still checks its session-bound CSRF token, so the cookie sent cross-site changes nothing else.
- **HS256 ID tokens:** as in Auth0, a confidential client can get ID tokens signed with HS256 keyed with its client secret (`id_token_signed_response_alg` `HS256`, with `HS256` in `signing.algorithms`); see [HS256 ID tokens](signing-keys.md#hs256-id-tokens). The Entra, Cognito, Okta, Google and Firebase profiles refuse it.
- **Faults:** `auth0_missing_audience` makes the access token a JWT addressed to `{issuer}/userinfo` only, the commonest Auth0 bug (an API must refuse it on `aud`); `auth0_missing_permission` leaves the API scopes out of `scope` and `permissions` empty, to test that the API enforces them; `auth0_wrong_org` puts another organization in `org_id` and `org_name`, to test the app's organization check. `wrong_audience` replaces the whole `aud` array; `expired` makes an opaque token expired too; the other JWT faults apply to the ID token when the access token is opaque. The Auth0 faults are accepted in the config file and the admin form only with the profile; a client that has one keeps it after a profile switch, where it does nothing.
- **Seeing it:** the admin overview shows the domain, the issuer, the discovery URL, the default audience, the number of organizations and the session cookie's `SameSite`.

Settings (`auth0-python`'s authentication client and `TokenVerifier` are checked against IdPify; the others follow their documentation):

| Library | Settings |
|---|---|
| auth0-spa-js, auth0-react | `domain: "idp.test"`, `clientId`, `authorizationParams: {audience: "https://api.example.com/"}`, and the app's origin in the client's `allowed_origins`. `getTokenSilently` works with the defaults (silent authentication in a hidden iframe; across sites only over https and in browsers that allow third-party cookies) or with `useRefreshTokens: true` (`offline_access`); `loginWithPopup` works too. The web-message page is checked in Chromium with a hand-written page that follows the SDK's `runIframe` and `runPopup` (`src/utils.ts`) and `getTokenSilently` (`src/Auth0Client.ts`); the SDK itself is not run. |
| nextjs-auth0 | `AUTH0_DOMAIN=idp.test`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, `AUTH0_AUDIENCE`. |
| express-openid-connect | `issuerBaseURL: "https://idp.test"`, `clientID`, `clientSecret`, `authorizationParams: {response_type: "code", audience: "https://api.example.com/"}`. |
| express-oauth2-jwt-bearer | `auth({issuerBaseURL: "https://idp.test/", audience: "https://api.example.com/"})`; `requiredScopes` and `claimIncludes("permissions", …)` work as against Auth0. |
| auth0-python | `GetToken("idp.test", client_id, client_secret)`, `Users("idp.test")`, `RevokeToken(…)`; `TokenVerifier(signature_verifier=AsymmetricSignatureVerifier("https://idp.test/.well-known/jwks.json"), issuer="https://idp.test/", audience=client_id)`. |

Not emulated: the Management API (`/api/v2/…`) and its tokens; Actions, Rules and Hooks (custom claims come from users' `claims` and `groups_claim`); Universal Login and the `/u/…` pages (`/login` is IdPify's), `/activate` (the device flow's `verification_uri` stays `/device`); the MFA API, passwordless, `password-realm` and the `connection` parameter (ignored); social and enterprise connections and `federated` logout; `web_message_uri` and `web_message_target` (auth0.js's relay parameters), Allowed Web Origins as a list apart from `allowed_origins`, and the `_compat` fallback cookies; Auth0's HS256 signing; client grants (any confidential client may ask for any API); organizations for machine-to-machine apps, invitations and organization roles; wildcards in callback and logout URLs (`allowed_origins` takes [them](oidc.md#browser-apps-cors)); SAML attribute names of Auth0 as a SAML IdP; Auth0's exact error texts beyond "Service not found".

Example: [`examples/emulate-auth0-python`](../examples/emulate-auth0-python/) (`auth0-python`).

## Replacing Google Sign-In

Choose the Google profile, and an app that signs users in with Google (OAuth 2.0 and OpenID Connect at `accounts.google.com`) can use IdPify with only its URLs changed. This is compatibility with Google's sign-in protocols for testing; IdPify is not affiliated with Google, and shows no Google branding.

```json
"emulate": {"profile": "google", "google": {"issuer": "provider", "hosted_domains": ["example.com"]}}
```

Both settings are optional; `"emulate": {"profile": "google"}` works on its own.

Google's paths are served on IdPify's host, next to IdPify's own:

| Path | What |
|---|---|
| `/o/oauth2/v2/auth`, `/o/oauth2/auth` | authorization |
| `/token` | token, with Google's grants only (see [Emulation profiles](#emulation-profiles)) |
| `/v1/userinfo`, `/oauth2/v3/userinfo` | userinfo |
| `/oauth2/v2/userinfo`, `/userinfo/v2/me` | the older userinfo, with Google's v2 fields: `id` (the `sub`), `email` and `verified_email` (with `email`), `name`, `given_name`, `family_name`, `picture`, `locale` (with `profile`) and `hd` |
| `/oauth2/v3/certs` | JWKS |
| `/oauth2/v1/certs` | the keys as PEM certificates by key ID, what Google's Python and Node libraries fetch |
| `/tokeninfo`, `/oauth2/v3/tokeninfo` | token info |
| `/revoke`, `/o/oauth2/revoke` | revocation |
| `/.well-known/openid-configuration` | discovery, listing the paths above |

Both key URLs are served with `Cache-Control: public, max-age=3600`, as Google's. With the [device flow](oidc.md#device-flow) on, Google's device authorization endpoint `/device/code` is served and named by discovery, and answers [as Google's](oidc.md#the-device-flow-at-a-providers-paths). Userinfo and the JWKS answer [CORS](oidc.md#browser-apps-cors) as the root endpoints do.

- **Issuer:** `https://accounts.google.com` in every token, in root discovery and in the `iss` authorization response parameter, because Google's libraries accept only that issuer (and `accounts.google.com`). Generic OIDC libraries that insist that discovery's `issuer` equals the URL they fetched it from (openid-client, go-oidc) refuse that document; for them set `"issuer": "local"`, which uses the configured `issuer` instead. The SAML entity ID stays `issuer`. Tokens that claim Google's issuer are signed with IdPify's key: only an app told to fetch its keys from IdPify accepts them. Never point a production app's key URL at a test IdP.
- **RS256 only:** as Google signs with RS256 only, a client's `id_token_signed_response_alg` and `access_token_signed_response_alg` must be RS256 or unset; the config file, the admin form, registration and startup refuse another, and discovery lists only RS256. `signing.algorithms` can still enable PS256 and ES256 keys.
- **Opaque access tokens:** every access token is a random string, as Google's, never a JWT. Userinfo, `/introspect`, token exchange and tokeninfo accept it until it expires or is revoked, and refuse JWT access tokens. `/test/reset` forgets them, and with [`sessions.persist`](configuration.md#sessions-across-restarts) they survive a restart.
- **Token info:** `/tokeninfo?access_token=…` (GET or POST, no client authentication) answers `azp`, `aud`, `sub`, `scope`, `exp`, `expires_in`, and with the `email` scope `email` and `email_verified`, every value a string as Google writes them. Without either parameter it takes the access token from an `Authorization: Bearer` header, as Google does and as Node `google-auth-library`'s `getTokenInfo` sends it. `?id_token=…` answers the ID token's claims, numbers and booleans as strings; an ID token whose `iss` is `accounts.google.com` is accepted too. Anything unknown, expired or badly signed is 400 `{"error": "invalid_token"}`, and neither parameter is 400 `invalid_request`.
- **Revocation:** `/revoke` and `/o/oauth2/revoke` take `token` in the query or the form without client authentication, as Google's libraries send it, and answer 200; revoking an access token also revokes its refresh token, and the other way round. An unknown token is 400 `invalid_token`. `/o/oauth2/revoke` also takes GET. With client credentials, `/revoke` is IdPify's own (RFC 7009).
- **Subject:** `sub` is a 21-digit number derived from the user ID, the same on every start; a user whose ID is 1 to 21 digits (`"id": "109876543210987654321"`) keeps it. `login_hint` may be that `sub` or an email address, and fills in the username on the sign-in page.
- **Claims:** `email_verified` is a boolean; with `profile`, `given_name` and `family_name` come from the user's custom claims of those names, else from `name` split at the first space; `hd` is the email domain when it is in `hosted_domains` (or a custom `hd` claim). `picture` and `locale` pass through from custom claims. IdPify's own claims (`amr`, `acr`, `auth_time`, `sid`, `groups`) stay.
- **Refresh tokens:** the code flow returns one only with `access_type=offline`, as Google does (`offline_access` in the scope does not count). Any other `access_type` than `online` or `offline` is `invalid_request`. A refresh returns a new access token, and an ID token with `openid`, but no new refresh token: the refresh token stays valid. `include_granted_scopes` and `hd` are accepted and ignored. Other grants (password, device, `/test/token`) follow IdPify's `offline_access` rule.
- **Faults:** `google_wrong_hd` sets `hd` to `wrong-hd.example`, for apps that limit sign-in to a Workspace domain (check `hd`; the `hd` request parameter is only a hint); `google_email_unverified` makes `email_verified` false, for apps that link accounts by email; `google_issuer_without_scheme` sets `iss` to `accounts.google.com` (the configured issuer without its scheme under `local`), the other form Google issues, which a hand-written check may wrongly refuse; `google_no_refresh_token` leaves the refresh token out despite `access_type=offline`, as Google does after the first consent. The built-in faults keep working; those that break a signature apply to the ID token, `expired` makes the access token expired too, and `wrong_audience` shows in tokeninfo and introspection. The Google faults are accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows the issuer and the discovery, JWKS, PEM certificate and tokeninfo URLs.

Settings (Python `google-auth` 2.63.5 is checked against IdPify: `verify_oauth2_token` with a normal, a `google_issuer_without_scheme`, a `bad_signature`, an `expired` and a `wrong_audience` token, `verify_token` with the JWKS, and a code flow with PKCE, userinfo, tokeninfo, refresh and revocation; `google-auth-oauthlib` 1.5.0's `Flow` runs the code flow with `access_type=offline` and a refresh at `/token`, which refuses client credentials; the others follow their documentation). Here IdPify runs at `http://idp.test:8080`:

| Library | Settings |
|---|---|
| Python `google-auth` | `id_token.verify_token(token, Request(), audience=client_id, certs_url="http://idp.test:8080/oauth2/v3/certs")` checks Google's issuers, `aud` and `exp`. `verify_oauth2_token` has no URL parameter: in a test, set `google.oauth2.id_token._GOOGLE_OAUTH2_CERTS_URL = "http://idp.test:8080/oauth2/v1/certs"` first (it is read on every call). |
| Node `google-auth-library` | `new OAuth2Client({clientId, clientSecret, redirectUri, endpoints: {oauth2AuthBaseUrl: "http://idp.test:8080/o/oauth2/v2/auth", oauth2TokenUrl: "http://idp.test:8080/token", oauth2RevokeUrl: "http://idp.test:8080/revoke", tokenInfoUrl: "http://idp.test:8080/tokeninfo", oauth2FederatedSignonPemCertsUrl: "http://idp.test:8080/oauth2/v1/certs", oauth2FederatedSignonJwkCertsUrl: "http://idp.test:8080/oauth2/v3/certs"}})`; `verifyIdToken` and `getTokenInfo` then use IdPify. |
| passport-google-oauth20 | `authorizationURL: "http://idp.test:8080/o/oauth2/v2/auth"`, `tokenURL: "http://idp.test:8080/token"`, `userProfileURL: "http://idp.test:8080/oauth2/v3/userinfo"`. |
| Go `golang.org/x/oauth2` | `oauth2.Endpoint{AuthURL: "http://idp.test:8080/o/oauth2/v2/auth", TokenURL: "http://idp.test:8080/token"}` in place of `google.Endpoint`; for ID tokens, a verifier with `http://idp.test:8080/oauth2/v3/certs` and issuer `https://accounts.google.com`. |
| Spring Security | `spring.security.oauth2.client.provider.google.authorization-uri`, `token-uri`, `user-info-uri` and `jwk-set-uri` set to the paths above, and `user-name-attribute: sub`. Spring checks `iss` against `issuer-uri` when set: leave it out with `provider`, or use `local` and set it to IdPify's `issuer`. |
| Generic OIDC libraries | `"issuer": "local"`, and IdPify's `issuer` as the issuer URL. |

Not emulated: Google APIs other than sign-in (Drive, People and so on) and their scopes (other scope strings pass through), the `oauth2/v2/userinfo` shape with `id` and `verified_email`, service-account and domain-wide delegation tokens, Google Identity Services, One Tap, the incremental-authorization union of earlier grants, and Google's exact error texts. Google has no OpenID Connect logout; IdPify's `/logout` works as without the profile.

Examples: [`examples/emulate-google-auth-python`](../examples/emulate-google-auth-python/), [`examples/emulate-google-auth-node`](../examples/emulate-google-auth-node/).

## Replacing Firebase Authentication

Choose the Firebase profile, and a backend that accepts Firebase Authentication (or Identity Platform) ID tokens can verify IdPify's tokens with its production checks. This is compatibility with Firebase's token format and key publication for testing; IdPify is not affiliated with Google or Firebase, and shows no branding.

```json
"emulate": {"profile": "firebase", "firebase": {"project_id": "demo-idpify", "issuer": "provider"}}
```

- **Issuer and audience:** ID tokens have `iss` `https://securetoken.google.com/{project_id}` (with `"issuer": "local"`, `{issuer}/{project_id}`) and `aud` the project ID, whichever client asked for them. Access tokens stay IdPify's JWTs, with the same issuer and the client as `aud`. Tokens that claim Firebase's issuer are signed with IdPify's key: only a backend told to fetch its keys from IdPify accepts them.
- **Claims:** `sub` and `user_id` are the user ID (set `users[].id` for a fixed `uid`), with `auth_time`, `email` and `email_verified` when the user has an email, `name` when they have one, whatever the scope, and `firebase`: `{"identities": {"email": ["…"]}, "sign_in_provider": "password"}`, plus `"sign_in_second_factor": "totp"` after a TOTP sign-in. A custom claim `firebase` (an object) replaces those members, for example `{"sign_in_provider": "google.com", "identities": {"google.com": ["1234567890"]}}`; a custom `email_verified` is kept.
- **Keys and discovery:** the certificate map at `/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com`, the JWKS at `/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` (`@` or `%40`), both with `Cache-Control: public, max-age=3600`, and `/{project_id}/.well-known/openid-configuration` with the issuer and that JWKS. Any other project is 404.
- **RS256 only:** clients must use RS256 (or no algorithm setting), as under the Google profile.
- **Getting tokens:** `POST /test/token` (`{"client_id": "web", "username": "alice"}`) is the quickest; the code flow, the test-mode password grant and refresh issue the same shape, and a refresh keeps `auth_time`. An app on the Firebase client SDKs signs in through the [Identity Toolkit paths](#signing-in-with-the-firebase-client-sdks).
- **Sign-out:** ID tokens name the project, not a client, so `/logout` with `id_token_hint` also needs `client_id` to return to a `post_logout_redirect_uri`.
- **Fault:** `firebase_wrong_project` gives ID tokens `aud` `wrong-project-id` and the matching `iss`, still validly signed: a token from the staging project in production. The built-in faults (`expired`, `bad_signature`, `unknown_kid`, …) keep working. It is accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows the project ID, the issuer and the two key URLs.

Verifiers (the Python Admin SDK `firebase_admin` 7.8.0 and `google-auth`'s `verify_firebase_token` are checked against IdPify: a normal token is accepted, `firebase_wrong_project`, `bad_signature`, `unknown_kid` and `expired` are refused). Here IdPify runs at `http://idp.test:8080`:

| Verifier | Settings |
|---|---|
| Firebase Admin SDK (Python) | The key URL is a module constant: in a test, set `firebase_admin._token_gen.ID_TOKEN_CERT_URI = "http://idp.test:8080/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"` before `initialize_app(cred, {"projectId": "demo-idpify"})`. No real credential is needed: a `credentials.Base` whose `get_credential()` returns `google.auth.credentials.AnonymousCredentials()` will do. `auth.verify_id_token(token)` then checks the signature, `iss`, `aud`, `sub` and the times. |
| Firebase Admin SDK, emulator mode | With `FIREBASE_AUTH_EMULATOR_HOST` set, the Admin SDKs check `iss` and `aud` but neither the signature nor the times, so `bad_signature`, `unknown_kid` and `expired` pass: use the constant above to test those. |
| Python `google-auth` | `id_token.verify_firebase_token(token, Request(), audience="demo-idpify")` after setting `google.oauth2.id_token._GOOGLE_APIS_CERTS_URL` to the certificate map, or `verify_token(…, certs_url="http://idp.test:8080/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")`. |
| JWT libraries (Spring `jwk-set-uri`, jose, …) | JWKS URL `http://idp.test:8080/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com`, issuer `https://securetoken.google.com/demo-idpify`, audience `demo-idpify`. |

### Signing in with the Firebase client SDKs

With `emulate.firebase.toolkit_client` set, IdPify answers the Identity Toolkit and Secure Token calls an email-and-password sign-in makes, at the paths the client SDKs use with `connectAuthEmulator`. The app signs in with IdPify's users and gets ID tokens signed by IdPify's key, with the toolkit client's fault, and its backend verifies them as above.

```json
"emulate": {"profile": "firebase", "firebase": {"project_id": "demo-idpify", "toolkit_client": "web", "api_key": "test-key"}}
```

```js
// The app's Firebase config keeps its apiKey (test-key here); only the emulator URL points at IdPify.
connectAuthEmulator(auth, "http://localhost:8080");
await signInWithEmailAndPassword(auth, "alice@example.com", "alice-pass");
```

- **Paths** (all `POST`, with `?key=`): `/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword`, `/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize`, `/identitytoolkit.googleapis.com/v1/accounts:lookup`, `/identitytoolkit.googleapis.com/v1/accounts:signUp` and `/securetoken.googleapis.com/v1/token`. Without the profile or a toolkit client they are 404; if the toolkit client is deleted they answer `CONFIGURATION_NOT_FOUND`. Other methods get 405.
- **Sign-in:** `email` (any letter case) and `password` of an enabled user give `idToken`, `refreshToken`, `expiresIn` (the ID token lifetime, a string), `localId` (the user ID), `email`, `displayName` and `registered`. The ID token is the toolkit client's, built like every other one: `aud` the project, `amr` `["pwd"]`, the `firebase` claim, and the client's fault. Users sign in by email, so a user needs one, and an email shared by two users signs neither in (the log says why).
- **Second factor:** a sign-in the browser would continue to a second factor (the toolkit client's or the user's MFA set to `required`, or a user with TOTP under `optional`) gets no tokens. A user with TOTP gets Firebase's answer, `mfaPendingCredential` and `mfaInfo` (`mfaEnrollmentId`, `displayName`, `enrolledAt`, `totpInfo`), so the SDK raises `auth/multi-factor-auth-required`; finish with `getMultiFactorResolver(auth, error).resolveSignIn(TotpMultiFactorGenerator.assertionForSignIn(enrollmentId, code))`. That call's ID token has `amr` `["pwd","otp","mfa"]` and `firebase.sign_in_second_factor` `totp` with `firebase.second_factor_identifier` the enrollment ID (only toolkit tokens carry the identifier). A pending credential lasts 10 minutes and completes one sign-in; a wrong code (`INVALID_CODE`, which the SDK reports as `auth/invalid-verification-code`) leaves it usable, and a code is never accepted twice. Firebase documents neither the wrong-code error nor the lifetime, so both are IdPify's choices. Without TOTP (passkeys only, or MFA required with nothing enrolled) the answer is `OPERATION_NOT_ALLOWED`: sign that user in through IdPify's pages.
- **Sign-up:** with `emulate.firebase.sign_up` on (it is off by default), `createUserWithEmailAndPassword` creates an enabled user whose username and email are the `email` in lower case, with the `password` and the `displayName` if given, and `email_verified` `false`. The answer (`kind` `identitytoolkit#SignupNewUserResponse`, `idToken`, `refreshToken`, `expiresIn`, `localId`, `email`) signs the user in, and the new user is [provisioned](provisioning.md) like one created in the admin UI. Refusals, with nothing created: `ADMIN_ONLY_OPERATION` with sign-up off and for an anonymous sign-up (no email and no password), `MISSING_EMAIL`, `MISSING_PASSWORD`, `INVALID_EMAIL`, `WEAK_PASSWORD : Password should be at least 6 characters`, `EMAIL_EXISTS` when any user has that email, and `OPERATION_NOT_ALLOWED` when the toolkit client requires a second factor, which a new account cannot have.
- **Lookup** takes an `idToken` and answers the user's record (`localId`, `email`, `emailVerified`, `displayName`, `providerUserInfo`, `createdAt`, `lastLoginAt`, `mfaInfo`). The token must be one of IdPify's for the project, unexpired: tokens from the `firebase_wrong_project`, `bad_signature` or `expired` faults get `INVALID_ID_TOKEN`, as they would from Firebase.
- **Refresh:** `grant_type=refresh_token` (a form, as the SDK sends, or JSON) gives a new ID token in `id_token` and `access_token`, `expires_in`, `token_type` `Bearer`, `user_id` and `project_id` (the project ID, where Google returns the project number). As in Firebase, the refresh token is not rotated: the same one comes back. Unlike Firebase's, it expires after `tokens.refresh_token_ttl`, counted from the sign-in. Toolkit refresh tokens only work here, not at `/token`, and other refresh tokens not here (`INVALID_REFRESH_TOKEN`). A user disabled or deleted since gets `USER_DISABLED` or `USER_NOT_FOUND`, which signs the app out; once the user is enabled again, the old refresh token gets `TOKEN_EXPIRED`, as Firebase ends refresh tokens when a user is disabled or deleted.
- **Errors** have Google's shape, `{"error": {"code": 400, "message": "INVALID_LOGIN_CREDENTIALS", "errors": [{"message": …, "domain": "global", "reason": "invalid"}]}}`, with the codes the SDKs map: `INVALID_LOGIN_CREDENTIALS` for an unknown email and a wrong password alike (Firebase's answer with email enumeration protection, the default for new projects; with `emulate.firebase.email_enumeration_protection` set to `false`, the older `EMAIL_NOT_FOUND` and `INVALID_PASSWORD` instead, which the SDKs report as `auth/user-not-found` and `auth/wrong-password`), `USER_DISABLED`, `MISSING_PASSWORD`, `INVALID_EMAIL`, `UNSUPPORTED_TENANT_OPERATION` for a `tenantId`, `INVALID_ARGUMENT` for a body that is not one JSON object, and for a wrong or missing key with `api_key` set, `API key not valid. Please pass a valid API key.`
- **Browser apps:** the five paths answer CORS for the toolkit client's allowed origins (its redirect URIs' origins, `allowed_origins`, `allow_any_origin`) and allow the headers the SDKs send (`X-Client-Version`, `X-Firebase-gmpid`, …), never with credentials. Another origin gets 403 before the password is checked. Requests without `Origin` (servers, scripts, `curl`) are answered as usual.
- **Persistence:** with `sessions.persist`, toolkit refresh tokens survive a restart; sign-ins waiting for a second factor do not, and `/test/reset` forgets both.

The shapes follow the Firebase JS SDK's auth sources (`packages/auth/src/api/index.ts`, `api/authentication/email_and_password.ts`, `api/authentication/token.ts`, `api/authentication/mfa.ts`, `api/account_management/account.ts`, `mfa/mfa_info.ts`, `api/errors.ts`) and Google's Identity Platform REST reference. They are checked with a browser page that sends exactly those requests with `fetch` from another origin, over http and https, and with the Python Admin SDK `firebase_admin` 7.8.0 verifying the tokens it receives (the SDK itself is not part of the check).

Not emulated: other Identity Toolkit methods (`accounts:update`, `accounts:delete`, `sendOobCode`, `createAuthUri`, `signInWithIdp`), so account changes, password reset, email links, phone, anonymous and provider sign-in; SMS and email second factors and enrolling factors through the toolkit; custom tokens, session cookies, multi-tenancy (`firebase.tenant`); the emulator's own `/emulator/v1` endpoints; and Admin SDK user management (`verify_id_token(check_revoked=True)` and `get_user` need it).

Example: [`examples/emulate-firebase-admin-python`](../examples/emulate-firebase-admin-python/) (the Firebase Admin SDK for Python).

## Replacing Keycloak

Choose the Keycloak profile, and an app or API configured for a Keycloak realm can use IdPify with IdPify's address in place of the Keycloak server's. This is compatibility with Keycloak's OIDC, OAuth 2.0 and SAML protocol surface for testing; IdPify is not affiliated with the Keycloak project and reuses none of its code.

```json
"emulate": {"profile": "keycloak", "keycloak": {"realm": "shop", "client_roles": {"orders": {"staff": ["reader"]}}}}
```

- **Settings:** `realm` (default `master`; letters, digits, `.`, `_` and `-`, at most 64) and `client_roles`, which gives the members of an IdPify group roles of a client: `{client ID: {group: [roles]}}`. Both are optional.
- **Issuer:** `{issuer}/realms/{realm}` in every OIDC token, such as `https://idp.test/realms/shop`. One realm per server: another realm's paths are 404.
- **Endpoints**, under `{issuer}/realms/{realm}/protocol/openid-connect/`: `auth`, `token`, `userinfo`, `certs`, `logout`, `token/introspect`, `revoke` and `ext/par/request`, `auth/device` with the [device flow](oidc.md#device-flow) on and `ext/ciba/auth` with [CIBA](oidc.md#ciba) on. Discovery at `/realms/{realm}/.well-known/openid-configuration`. [Registration](oidc.md#dynamic-client-registration) stays at its root endpoint. The root endpoints keep working, and the admin overview shows the realm issuer, discovery URL and SAML descriptor. Browser apps get [CORS](oidc.md#browser-apps-cors) on these paths as on the root ones.
- **Users:** `sub` is the user's ID when it is a UUID, otherwise a UUID derived from it and the realm issuer, the same on every start. `preferred_username` is the username in every token and in userinfo.
- **Scopes:** `profile` and `email` are granted with every request, as Keycloak's default client scopes are, and the consent page shows them without a checkbox. `microprofile-jwt` adds `upn` and `groups` (the realm roles). Without it there is no `groups` claim, also not with `groups` or `profile`.
- **Access tokens:** `typ` `Bearer`, `azp` the client, `sid` the session (the ID token's), `scope`, the `profile` and `email` claims, `allowed-origins` (the origins of the client's redirect URIs and its allowed origins, or `*`), and the roles: `realm_access.roles` (`default-roles-{realm}`, `offline_access`, `uma_authorization` and the user's groups) and `resource_access`, with the `account` client's roles (`manage-account`, `manage-account-links`, `view-profile`) and those `client_roles` gives the user. `aud` is the clients the user has roles of other than the requester, then `account` (one value is a string, several an array), or the [API](oidc.md#apis-and-token-exchange) a scope names. App-only tokens (`client_credentials`) have `preferred_username` `service-account-{client}`, the default realm roles and no `aud`. The JWT `typ` header stays `at+jwt`.
- **ID tokens and userinfo:** `typ` `ID` and `azp` in ID tokens, `acr` `1`, or `2` after two factors; no roles.
- **Refresh tokens:** with every user grant, `offline_access` or not; a JWT signed HS512 with a key made at start and never published, with `typ` `Refresh` (`Offline` with `offline_access`), so apps that decode it, as keycloak-js does, read its expiry. A refresh gives a new one and the old one keeps working until it expires, as Keycloak's default is. Set `tokens.refresh_token_ttl` to `"30m"` for Keycloak's default session lifetime. The token response adds `refresh_expires_in`, `not-before-policy` and `session_state` (the `sid`), and the authorization response `session_state`.
- **Errors at the realm's paths:** the token path answers as Keycloak does: `invalid_client` (unknown client) and `unauthorized_client` (wrong secret), both `Invalid client or Invalid client credentials`; `invalid_grant` with `Invalid user credentials`, `Code not valid`, `Incorrect redirect_uri`, `PKCE verification failed: Code mismatch`, `PKCE code verifier not specified` or `Invalid refresh token`. Userinfo answers in the `WWW-Authenticate` header with an empty body (`error_description="Token verification failed"`), and 403 `insufficient_scope` for a token without `openid`. Introspection adds `username`, `client_id` and `token_type`. The root paths keep IdPify's answers.
- **Sign-out:** `…/protocol/openid-connect/logout` needs `id_token_hint` or `client_id` with `post_logout_redirect_uri`, refuses a hint that is not this realm's ID token or whose `azp` is not the `client_id` given, and an unregistered redirect URI, with a 400 page that ends nothing. With a hint for the browser's session it signs out at once; otherwise it asks on a confirmation page first. A POST with `refresh_token` and the client's credentials is the server-side sign-out: it ends that refresh token's session, tells the session's other apps, and answers 204; with an offline token it ends that session's offline tokens and leaves the browser signed in. Whenever a session ends (any sign-out, a SAML logout, an administrator's revocation), its refresh tokens stop working, except offline tokens, as in Keycloak.
- **SAML:** the IdP's entity ID is the realm URL (`{issuer}/realms/{realm}`), in every SAML message and in the metadata. `/realms/{realm}/protocol/saml` takes AuthnRequests, LogoutRequests and LogoutResponses (Redirect and POST) and SOAP logout, and `/realms/{realm}/protocol/saml/descriptor` is the metadata with that address. IdPify's `/saml/...` paths keep working with the realm's entity ID. Assertions carry `Role` with the realm roles.
- **Faults:** `keycloak_no_audience` leaves `aud` out of access tokens, and `keycloak_missing_roles` leaves out `realm_access` and `resource_access`. The Keycloak faults are accepted in the config file and the admin form only with the profile.

Settings (the code flow, refresh, userinfo, introspection and sign-out are checked against IdPify with plain HTTP calls; the libraries follow their documentation):

| Library | Settings |
|---|---|
| keycloak-js | `new Keycloak({url: "https://idp.test", realm: "shop", clientId: "web"})`, and `checkLoginIframe: false` in `init`: IdPify has no login-status iframe. |
| Spring Security | `spring.security.oauth2.client.provider.keycloak.issuer-uri=https://idp.test/realms/shop`, and for a resource server `spring.security.oauth2.resourceserver.jwt.issuer-uri` with the same value. |
| Quarkus OIDC | `quarkus.oidc.auth-server-url=https://idp.test/realms/shop`. |
| Auth.js (NextAuth) Keycloak provider | `issuer: "https://idp.test/realms/shop"`. |
| Generic OIDC libraries | Issuer `https://idp.test/realms/shop`. |

Not emulated: the Admin REST API and the Account Console, the login-status iframe and third-party-cookie check pages, wildcards in redirect URIs, composite roles, client scopes beyond those above, identity brokering and user federation, UMA and the authorization services, token exchange's Keycloak-specific parameters, and Keycloak's login, error and account pages.

Example: [`examples/emulate-keycloak`](../examples/emulate-keycloak/).

## Replacing Sign in with Apple

Choose the Apple profile, and an app that offers Sign in with Apple on the web (Apple's REST API at `appleid.apple.com`, or Sign in with Apple JS) can use IdPify with only its URLs changed. This is compatibility with Apple's sign-in protocol for testing; IdPify is not affiliated with Apple, and shows no Apple branding.

```json
"emulate": {"profile": "apple", "apple": {"team_id": "EXAMPLE123", "issuer": "provider", "real_user_status": 2}}
```

`team_id` is required: ten upper-case letters or digits, the team ID from the app's Apple developer account. `issuer` and `real_user_status` are optional.

Apple's paths are served on IdPify's host, next to IdPify's own:

| Path | What |
|---|---|
| `/auth/authorize` | authorization, with Apple's rules (below) |
| `/auth/token` | token, with the code and refresh grants only and Apple's client secret |
| `/auth/revoke` | revocation: 200 with an empty body |
| `/auth/keys` | JWKS |
| `/.well-known/openid-configuration` | discovery: Apple's document, with exactly Apple's members and these paths |

A client is set up as a `private_key_jwt` client whose `jwks` holds the public half of the app's signing key (the `.p8` key from the developer account), with its key ID as `kid`:

```json
{"client_id": "com.example.web", "redirect_uris": ["https://app.example/callback"], "token_endpoint_auth_method": "private_key_jwt",
 "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "ABC123DEFG", "x": "…", "y": "…"}]}}
```

- **Issuer:** `https://appleid.apple.com` in every ID token, in discovery and in the `iss` authorization response parameter, which Apple libraries compare. For generic OIDC libraries that want discovery's `issuer` to be its URL, set `"issuer": "local"`. Tokens that claim Apple's issuer are signed with IdPify's key: only an app told to fetch its keys from IdPify accepts them. Never point a production app's key URL at a test IdP.
- **Client secret:** at `/auth/token` and `/auth/revoke` the app sends `client_id` and `client_secret` in the form (HTTP Basic is refused); the secret is an ES256 JWT the app signs with its key, as Apple asks: header `kid` (a key in the client's `jwks`), `iss` the team ID, `sub` the client ID, `aud` `https://appleid.apple.com`, `iat` not in the future and `exp` at most six months after it, checked on real time. Anything else is `invalid_client`. IdPify's own `/token` takes the client as any `private_key_jwt` client.
- **Authorization rules:** `response_type` `code` or `code id_token` (no implicit setting needed); `id_token` needs `response_mode` `fragment` or `form_post`; the `name` and `email` scopes need `form_post`; anything else is refused with Apple's error. A cancelled sign-in answers `error=user_cancelled_authorize`. `openid` is always granted, so every token response has an ID token.
- **The first authorization:** the first time a user authorizes a client, the answer carries a `user` form field, a JSON string with what the scopes ask for: `{"name": {"firstName": "…", "lastName": "…"}, "email": "…"}`. The name comes from the user's `given_name` and `family_name` claims, else from `name` split at the first space. Later authorizations have no `user`, as Apple sends it once only: an app must store it then. With the `email` scope the first authorization asks Share my email or Hide my email; hidden, the app gets a relay address `…@privaterelay.appleid.com`, the same for the user and team every time, in `user` and in every ID token after, with `is_private_email` true. The choice is kept with the user; to start over, delete the client or reset with `/test/reset`.
- **Subject and claims:** `sub` is in Apple's form (`000000.<32 hex>.0000`), derived from the user and the team ID, so the same for the team's clients. The ID token has `nonce_supported` true, and when the first authorization included `email`: `email`, `email_verified` (true) and `is_private_email`; no `name`, `preferred_username` or `groups`, as Apple's. With `real_user_status` set (0 unsupported, 1 unknown, 2 likely real) the first authorization's ID token carries it, as Apple's does for native apps. Tokens from `/test/token` and IdPify's own paths carry the same claims.
- **Tokens:** access tokens are opaque (Apple has no endpoint that reads them; IdPify's `/userinfo` and `/introspect` do). The code grant returns a refresh token; a refresh returns a new ID token and access token, and no new refresh token: the refresh token stays valid until revoked. `expires_in` is 3600.
- **Errors:** at `/auth/token` and `/auth/revoke` an error is 400 `{"error": "invalid_grant"}` and nothing else, as Apple's: `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type` or `invalid_scope`. IdPify's log line for the request has the description.
- **RS256 only:** as Apple signs with RS256 only, a client's `id_token_signed_response_alg` and `access_token_signed_response_alg` must be RS256 or unset.
- **Faults:** `apple_string_booleans` sends `email_verified` and `is_private_email` as the strings `"true"` and `"false"`, which Apple also sends, for apps that compare with a boolean; `apple_no_user` leaves the `user` field out of the first authorization, for apps that must cope without a name. The built-in faults keep working. The Apple faults are accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows the issuer and the discovery, token and key URLs.

Here IdPify runs at `http://idp.test:8080`:

| Library | Settings |
|---|---|
| Your own code | Authorization URL `http://idp.test:8080/auth/authorize`, token URL `http://idp.test:8080/auth/token`, key URL `http://idp.test:8080/auth/keys`; the ID token's issuer stays `https://appleid.apple.com`. |
| Generic OIDC libraries | `"issuer": "local"`, and IdPify's `issuer` as the issuer URL; they read the paths from discovery. |

Not emulated: the native flows (AuthenticationServices), server-to-server notifications (email disabled, consent revoked, account deleted), account transfer between teams (`transfer_sub`), Sign in with Apple at Work & School, the user stopping use of Apple ID with the app (delete the client or use `/test/reset`), and mail through the relay. Apple has no OpenID Connect logout; IdPify's `/logout` works as without the profile.

Example: [`examples/emulate-apple`](../examples/emulate-apple/).

## Replacing Azure AD B2C

Choose the B2C profile, and an app built for Azure AD B2C (user flows such as `B2C_1_signupsignin1`, or custom policies) can use IdPify with only its host changed. This is compatibility with B2C's OpenID Connect surface for testing; IdPify is not affiliated with Microsoft, and shows no Microsoft branding.

```json
"emulate": {"profile": "b2c", "b2c": {"tenant": "contosob2c", "tenant_id": "8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab",
  "policies": ["B2C_1_signupsignin1", "B2C_1A_signin"], "policy_claim": "tfp"}}
```

`tenant` (the name in `{tenant}.onmicrosoft.com`) and `tenant_id` are required; `policies` defaults to `["B2C_1_signupsignin1"]` and `policy_claim` to `tfp`.

B2C's paths are served on IdPify's host, for every policy and with both tenant forms, `{tenant}.onmicrosoft.com` and the tenant ID. Here for `contosob2c` and `B2C_1_signupsignin1`:

| Path | What |
|---|---|
| `/contosob2c.onmicrosoft.com/B2C_1_signupsignin1/v2.0/.well-known/openid-configuration` | the policy's discovery |
| `/contosob2c.onmicrosoft.com/B2C_1_signupsignin1/oauth2/v2.0/authorize` | authorization |
| `/contosob2c.onmicrosoft.com/B2C_1_signupsignin1/oauth2/v2.0/token` | token |
| `/contosob2c.onmicrosoft.com/B2C_1_signupsignin1/oauth2/v2.0/logout` | sign-out |
| `/contosob2c.onmicrosoft.com/B2C_1_signupsignin1/discovery/v2.0/keys` | JWKS |

The policy segment may also be in lower case, or left out with the policy in `p` (`/contosob2c.onmicrosoft.com/oauth2/v2.0/authorize?p=B2C_1_signupsignin1`, any case), as MSAL sends it. A policy that is not configured is not served: 404 in the path, a 400 page in `p`.

- **Issuer:** `{issuer}/{tenant_id}/v2.0/`, with the trailing slash, in every token and discovery document (B2C's default "issuer claim" setting).
- **Claims:** `sub` and `oid` are the user's object ID (a GUID derived from the user, the same for every app), `ver` is `1.0`, and `tfp` names the policy the sign-in went through, as configured (`acr` instead with `"policy_claim": "acr"`). ID tokens carry `emails` (an array with the user's email), `name`, `given_name` and `family_name` (custom claims of those names, else `name` split at the first space), and no `email`, `preferred_username`, `groups` or IdPify's `acr`. `amr`, `auth_time` and `sid` stay.
- **APIs:** an API is a client with `api_scopes`, and its scopes are named in B2C's form, `https://contosob2c.onmicrosoft.com/{api client ID}/{scope}` (or `/.default`). The access token has `aud` the API, `scp` and `azp`.
- **Policies are kept apart:** a code or refresh token can be redeemed only at the token path of the policy that issued it; at another (or for a code from IdPify's own `/authorize`) the answer is 400 `invalid_grant` with `AADB2C90088`, and the code is used up.
- **Grants:** authorization code (with PKCE), refresh (with `offline_access`) and client credentials. Other grants are refused with `AADB2C90086`; the test-mode password grant still works at `/token`.
- **Errors:** every refusal at a policy's token path keeps its `error` and has an `error_description` of `AADB2C<code>: `, a text, and `Correlation ID` and `Timestamp` lines: `invalid_grant` `AADB2C90080`, `invalid_client` `AADB2C90081`, `invalid_request` `AADB2C90083`, `unsupported_grant_type` `AADB2C90086`, `invalid_scope` `AADB2C90117`. Microsoft documents the codes but not which error carries each, so test for the code, not the text. A cancelled sign-in returns `error=access_denied` with `AADB2C90091`.
- **Token response:** also `not_before` and `expires_on` (Unix times), `id_token_expires_in`, and with a refresh token `refresh_token_expires_in`.
- **Sign-out:** the policy's logout path ends the session as `/logout` does. It redirects only to a registered `post_logout_redirect_uri` (B2C can be set to allow any; IdPify never redirects to an unregistered URI).
- **RS256 only**, as B2C signs with RS256.
- **Faults:** `b2c_wrong_policy` names `B2C_1_wrong_policy` in `tfp`, for apps that must check which policy a token comes from (a sign-in token used for a password reset flow, for instance); `b2c_acr_policy` puts the policy in `acr` instead of `tfp`, the older policies' form. The built-in faults keep working. The B2C faults are accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows "Azure AD B2C", the issuer and each policy's discovery URL.

Here IdPify runs at `https://idp.test`:

| Library | Settings |
|---|---|
| MSAL.js | `authority: "https://idp.test/contosob2c.onmicrosoft.com/B2C_1_signupsignin1"`, `knownAuthorities: ["idp.test"]`. |
| Microsoft.Identity.Web | `"Instance": "https://idp.test/"`, `"Domain": "contosob2c.onmicrosoft.com"`, `"SignUpSignInPolicyId": "B2C_1_signupsignin1"`, `"ClientId"`. |
| Generic OIDC libraries | the policy's discovery URL above. |

Not emulated: the `tfp` issuer form, ROPC user flows, custom policy (Identity Experience Framework) behaviour, sign-up, profile edit and password reset pages (and their `newUser`, `idp` and `AADB2C90118`), SSO isolation and the "Require ID Token in logout requests" setting, custom domains, and `prompt` values other than IdPify's.

Example: [`examples/emulate-b2c`](../examples/emulate-b2c/).

## Replacing AD FS

Choose the AD FS profile, and an app built for Active Directory Federation Services (AD FS 2019 or later), over OpenID Connect or SAML, can use IdPify with only its host changed. This is compatibility with AD FS's protocol surface for testing; IdPify is not affiliated with Microsoft.

```json
"emulate": {"profile": "adfs", "adfs": {"domain": "contoso.com"}}
```

`domain` is the UPN suffix (`upn` is `{username}@{domain}`); it defaults to the issuer's host name.

| Path | What |
|---|---|
| `/adfs/.well-known/openid-configuration` | discovery |
| `/adfs/oauth2/authorize/` | authorization (also without the trailing slash) |
| `/adfs/oauth2/token/` | token (also without the trailing slash) |
| `/adfs/oauth2/devicecode` | device authorization, with `device_flow.enabled` |
| `/adfs/oauth2/logout` | sign-out |
| `/adfs/userinfo` | userinfo |
| `/adfs/discovery/keys` | JWKS |
| `/adfs/ls/` | SAML sign-in and Single Logout (Redirect and POST bindings) |
| `/FederationMetadata/2007-06/FederationMetadata.xml` | SAML metadata |

- **Two issuers, as in AD FS:** ID tokens and discovery have `{issuer}/adfs`; access tokens have `http://{host}/adfs/services/trust` (discovery's `access_token_issuer`, plain `http` as AD FS's Federation Service Identifier), which is also the SAML entity ID. An app that checks an access token must use `access_token_issuer`, not `issuer`; IdPify itself accepts only that issuer in access tokens under the profile.
- **Resources:** `resource` names an API (a client with `api_scopes`) by its client ID or `api://{client ID}`, at authorization and at the token endpoint; `scope=api://{client ID}/{scope}`, as MSAL sends it, works too. Without either the access token is for `urn:microsoft:userinfo`, AD FS's default resource. The token response names it in `resource`.
- **Userinfo** answers `sub` only, and only for a token for `urn:microsoft:userinfo`; another is refused with 401 `invalid_token` and `MSIS9921`.
- **Claims:** `sub` is pairwise, a hash of the client ID and the user, so each app sees its own value. ID tokens carry `upn`, `unique_name` (`{DOMAIN}\{username}`, the domain's first label in capitals), `sid` and `auth_time`, and the user claims only with the `allatclaims` scope. User access tokens carry `upn`, `unique_name`, `appid`, `apptype` (`Confidential` or `Public`), `ver` `1.0`, `scp`, `authmethod` (`urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport`, or `http://schemas.microsoft.com/claims/multipleauthn` after a second factor), `email`, `group` (a string for one group, an array for more) and `role` (a user's custom claim `roles`). Microsoft documents only the ID token claims; the access token claims are what AD FS's usual claim rules send, so an app should read the claims its own rules name.
- **Grants:** authorization code (with PKCE), implicit and hybrid, refresh, client credentials, the password grant, the device flow (the device code also accepted as `code`, as AD FS's documentation names it) and on-behalf-of (`urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of`). Other grants are refused at AD FS's token path.
- **Refresh tokens** are multi-resource: a refresh may name another API in `resource` and gets an access token for it. The refresh token used keeps working. They last 8 hours (AD FS's lifetime on unregistered devices) unless `tokens.refresh_token_ttl` is set, and the response has `refresh_token_expires_in`.
- **Errors:** a failed client authentication at the token path is `invalid_client` with `MSIS9622: Client authentication failed. …`; other refusals keep IdPify's wording, as Microsoft publishes no catalogue of MSIS codes.
- **Sign-out:** `/adfs/oauth2/logout` ends the session as `/logout` does. As in AD FS, `post_logout_redirect_uri` may be any of the client's registered redirect URIs as well as its post-logout redirect URIs (exact match).
- **SAML:** `/adfs/ls/` takes AuthnRequests and logout messages with IdPify's checks (signatures, "Require signed requests"). Assertions also carry AD FS's claim types: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn`, `…/name` (`{DOMAIN}\{username}`), `…/emailaddress`, `…/givenname`, `…/surname`, `http://schemas.xmlsoap.org/claims/Group` and `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`.
- **RS256 only**, as AD FS signs with RS256.
- **Faults:** `adfs_access_issuer` gives access tokens the ID token issuer (apps must check `access_token_issuer`); `adfs_no_upn` leaves `upn` out of every token. They are accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows "AD FS", both issuers, the discovery URL and the federation metadata URL.

Here IdPify runs at `https://idp.test`:

| Library | Settings |
|---|---|
| MSAL.js / MSAL for Python | `authority: "https://idp.test/adfs"`, `knownAuthorities: ["idp.test"]` (MSAL.js); `authority="https://idp.test/adfs"`, `validate_authority=False` (Python). |
| Microsoft.Identity.Web / OWIN OpenID Connect | `"Authority": "https://idp.test/adfs"`, `"ClientId"`, `"ClientSecret"`; access tokens for your API are validated with `ValidIssuer = "http://idp.test/adfs/services/trust"`. |
| SAML (Sustainsys.Saml2, Spring Security SAML, …) | metadata `https://idp.test/FederationMetadata/2007-06/FederationMetadata.xml`, entity ID `http://idp.test/adfs/services/trust`. |

Not emulated: WS-Federation (`wa=wsignin1.0`, `wsignout1.0`) and WS-Trust, Windows integrated authentication, the sign-on page `/adfs/ls/idpinitiatedsignon.aspx` (IdPify's own IdP-initiated sign-on works), application groups and per-client API permissions, MSIS codes other than `MSIS9622` and `MSIS9921`, `pwd_exp` and `pwd_url`, the certificate scopes and token binding, SAML artifact binding.

Example: [`examples/emulate-adfs`](../examples/emulate-adfs/).

## Replacing GitHub

Choose the GitHub profile, and an app with "Sign in with GitHub" (an OAuth app) can be tested against IdPify by pointing it at IdPify as it would be pointed at GitHub Enterprise Server. GitHub is OAuth 2.0, not OpenID Connect: the app gets an access token and reads the user from GitHub's REST API. This is compatibility with GitHub's OAuth surface for testing; IdPify is not affiliated with GitHub.

```json
"emulate": {"profile": "github", "github": {"expiring_tokens": true}}
```

`expiring_tokens` defaults to `true`, GitHub's default for new OAuth apps.

| Path | What |
|---|---|
| `/login/oauth/authorize` | authorization (no `response_type` needed) |
| `/login/oauth/access_token` | token |
| `/login/device/code` | device authorization, with `device_flow.enabled` |
| `/api/v3/user` | the signed-in user |
| `/api/v3/user/emails` | the user's addresses |

- **Token answers** are form-encoded (`access_token=gho_…&scope=read%3Auser%2Cuser%3Aemail&token_type=bearer`) unless `Accept` asks for `application/json` or `application/xml` (`<OAuth>…</OAuth>`). `token_type` is `bearer`, the scopes are separated by commas, and there is never an ID token. A code needs no `grant_type`.
- **Errors** are answered with HTTP 200, as GitHub does, with `error`, `error_description` and `error_uri`: `incorrect_client_credentials`, `bad_verification_code` (also a PKCE failure), `redirect_uri_mismatch`, `bad_refresh_token`, `unsupported_grant_type`. An app must check for `error` in a 200 answer.
- **Tokens** are opaque, `gho_` and 36 letters and digits. With expiring tokens (the setting, or `offline_access` in the request) they last 8 hours and come with a refresh token for 6 months (`expires_in` 28800, `refresh_token_expires_in` 15897600; `tokens.access_token_ttl` and `refresh_token_ttl` change them); a refresh returns a new pair and ends the old access token. With `"expiring_tokens": false` there is no refresh token and no `expires_in`, and the token lasts a year.
- **Authorization:** `login` suggests the account to sign in; PKCE is S256 only (`plain` is refused); a loopback redirect URI matches on any port; a cancelled sign-in returns `error=access_denied` with `The user has denied your application access.` and GitHub's `error_uri`. `allow_signup` and `prompt` are accepted and ignored.
- **REST:** `/api/v3/user` takes `Authorization: Bearer <token>` or `token <token>` and answers `login` (the username), `id` (a number from the user ID, the same on every start), `node_id`, `name`, `email` (or `null`), `avatar_url`, `html_url`, `type` `User`, `site_admin` and the creation times, with `X-OAuth-Scopes` (the token's scopes, `, `-separated). `/api/v3/user/emails` answers the user's address as primary and verified, and needs the `user:email` or `user` scope; without it the answer is 404 (GitHub documents 404 or 403). An unknown, expired or ended token, or one bound to a DPoP key or a certificate at IdPify's own `/token`, gets 401 `{"message": "Bad credentials", …}`.
- **Device flow:** `/login/device/code` answers `device_code`, `user_code` (`WDJB-MJHT` style), `verification_uri` (IdPify's `/device`), `expires_in` and `interval`, form-encoded unless `Accept` asks for JSON; polling answers HTTP 200 with `authorization_pending`, `slow_down` (with the new `interval`), `expired_token`, `access_denied` or `incorrect_device_code`. The device code may be polled without a client secret.
- **CORS:** none at the token endpoint, as GitHub's; a browser app cannot exchange a code there.
- **Faults:** `github_null_email` makes `/api/v3/user` answer `email` null (the user has no public address: the app must read `/user/emails`); `github_unverified_email` makes the primary address unverified. They are accepted in the config file and the admin form only with the profile.
- **Seeing it:** the admin overview shows "GitHub", the authorization URL and the API base URL.

Here IdPify runs at `https://idp.test`:

| Library | Settings |
|---|---|
| Auth.js (NextAuth) | `GitHub({ enterprise: { baseUrl: "https://idp.test" } })` |
| OmniAuth GitHub | `client_options: { site: "https://idp.test/api/v3", authorize_url: "https://idp.test/login/oauth/authorize", token_url: "https://idp.test/login/oauth/access_token" }` |
| Passport (passport-github2) | `authorizationURL`, `tokenURL` as above, `userProfileURL: "https://idp.test/api/v3/user"` |
| Go (`golang.org/x/oauth2`) | `oauth2.Endpoint{AuthURL: "https://idp.test/login/oauth/authorize", TokenURL: "https://idp.test/login/oauth/access_token"}`, the API at `https://idp.test/api/v3/` |

Not emulated: GitHub Apps (installation tokens, `ghu_` and `ghs_` tokens, app JWTs), the rest of the REST API and GraphQL, token revocation and the OAuth app management API, wildcard and subpath redirect URIs, rate limit headers, the 403 after repeated bad credentials, and the `api.github.com` host (the `/api/v3` base stands for it).

Example: [`examples/emulate-github`](../examples/emulate-github/).
