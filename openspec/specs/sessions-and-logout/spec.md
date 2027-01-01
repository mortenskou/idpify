# sessions-and-logout Specification

## Purpose
The browser session after sign-in, keeping sessions across restarts, and ending them: OpenID Connect RP-initiated logout and the back-channel and front-channel notifications to the apps in the session.

## Requirements

### Requirement: Completed sign-in creates a session
When a sign-in attempt completes, the system SHALL create a session for the user holding the methods used and the time of authentication, set the `idpify_session` cookie, record the user's last sign-in time, and end the attempt by clearing the `idpify_flow` cookie.

#### Scenario: Session after sign-in
- **GIVEN** a user who needs no second factor
- **WHEN** the password step succeeds
- **THEN** the response sets `idpify_session`, clears `idpify_flow`, the user's last sign-in time is set, and `/account` is served to that browser

#### Scenario: No session cookie without sign-in
- **GIVEN** a browser that has not completed a sign-in
- **WHEN** it requests `/account`
- **THEN** the response is a 303 redirect to the sign-in page

### Requirement: Cookies are protected
The `idpify_session` and `idpify_flow` cookies MUST be `HttpOnly`, `SameSite=Lax` and scoped to path `/`, except that under the Auth0 profile with an `https` issuer the session cookie SHALL be `SameSite=None` (auth0-compatibility). They MUST be `Secure` when the configured issuer is an `https` URL and MUST NOT be `Secure` when it is `http`. The session cookie SHALL be a browser-session cookie with no `Max-Age`.

#### Scenario: Issuer over http
- **GIVEN** an issuer with an `http` URL
- **WHEN** a sign-in completes
- **THEN** both cookies are `HttpOnly`, `SameSite=Lax`, path `/`, and not `Secure`

#### Scenario: Issuer over https
- **GIVEN** an issuer with an `https` URL
- **WHEN** a sign-in completes
- **THEN** both cookies are `HttpOnly`, `SameSite=Lax` and `Secure`

#### Scenario: Cookie lifetimes
- **WHEN** a sign-in completes
- **THEN** the session cookie has a value and no `Max-Age`, and the flow cookie is deleted

#### Scenario: Only the Auth0 profile over https relaxes SameSite
- **GIVEN** three servers with an `https` issuer: one without a profile, one with the Okta profile, one with the Auth0 profile
- **WHEN** a sign-in starts and completes on each
- **THEN** the flow cookie is `SameSite=Lax` on all three, and the session cookie is `SameSite=Lax` on the first two and `SameSite=None` and `Secure` on the third

### Requirement: Sessions expire
A session SHALL be valid for `tokens.session_ttl` from its creation (8 hours when not configured). The system MUST ignore an expired session and a session cookie that names no session.

#### Scenario: Default lifetime
- **GIVEN** a configuration without `tokens.session_ttl`
- **WHEN** the configuration is loaded
- **THEN** the session lifetime is 8 hours

#### Scenario: Configured lifetime
- **GIVEN** a configuration with `tokens.session_ttl` set to 90 seconds
- **WHEN** a sign-in completes
- **THEN** the session expires 90 seconds after its creation

#### Scenario: Expired session
- **GIVEN** a browser whose session has passed its lifetime
- **WHEN** it requests `/account`
- **THEN** it is treated as not signed in and redirected to the sign-in page

#### Scenario: Cookie naming no session
- **WHEN** a browser sends an `idpify_session` cookie with a made-up value to `/account`
- **THEN** the response is a 303 redirect to the sign-in page

### Requirement: A new sign-in replaces the browser's session
When a sign-in completes in a browser that already holds a session, the system MUST end the old session. Tokens tied to the old session, including its CSRF token, MUST stop working. When the same user signs in again, the new session SHALL keep the old one's `sid`, SAML `SessionIndex` and the apps it signed in to, so logout still reaches them.

#### Scenario: Signing in again
- **GIVEN** a browser with a session
- **WHEN** the user signs in again in that browser (for example after `prompt=login`)
- **THEN** exactly one session exists for that browser and it is not the old one

#### Scenario: CSRF token of the replaced session
- **GIVEN** a CSRF token issued for a session that has since been replaced
- **WHEN** the browser posts a state-changing account form with that token
- **THEN** the response is 403

#### Scenario: Step-up keeps the apps
- **GIVEN** a browser whose session signed in to a client with a back-channel logout URI
- **WHEN** the same user steps up to MFA in that browser and then signs out
- **THEN** that client receives a logout token whose `sid` is the one in its ID token, and the cookie from before the step-up no longer works

#### Scenario: Another user starts fresh
- **GIVEN** a browser whose session signed in to a client with a back-channel logout URI
- **WHEN** a different user signs in in that browser and then signs out
- **THEN** that client receives no logout token

### Requirement: Session ends when its user is disabled or deleted
The system MUST end a session on its next use when its user has been disabled or no longer exists.

#### Scenario: User disabled while signed in
- **GIVEN** a signed-in user who is then disabled
- **WHEN** the browser requests `/account`
- **THEN** it is treated as not signed in and the session no longer exists

#### Scenario: User deleted while signed in
- **GIVEN** a signed-in user who is then deleted
- **WHEN** the browser requests `/account`
- **THEN** it is treated as not signed in and the session no longer exists

### Requirement: Session records where it came from
The system SHALL record on each session the client address, the user agent and the methods used, and show them in the admin session list. The client address SHALL be the peer address without its port. Only when the configuration says the proxy is trusted SHALL it instead be the last entry of the `X-Forwarded-For` header, when that is present and not empty. A header sent to a server that does not trust a proxy MUST be ignored.

#### Scenario: Behind a proxy
- **GIVEN** `trust_proxy` is on, and a sign-in request with `X-Forwarded-For: 198.51.100.9, 203.0.113.7` and a `User-Agent`
- **WHEN** the sign-in completes
- **THEN** the session records address `203.0.113.7`, that user agent, and methods `pwd`, and the admin session list shows `203.0.113.7`

#### Scenario: Direct connection
- **GIVEN** a sign-in request without `X-Forwarded-For`
- **WHEN** the sign-in completes
- **THEN** the session records the peer address without a port

#### Scenario: Forged header without a trusted proxy
- **GIVEN** `trust_proxy` is off, which is the default
- **WHEN** a sign-in request carries `X-Forwarded-For: 203.0.113.7`
- **THEN** the session records the peer address, and `203.0.113.7` does not appear in the admin session list

#### Scenario: Trusted proxy sends no usable entry
- **GIVEN** `trust_proxy` is on
- **WHEN** a sign-in request has no `X-Forwarded-For`, or one whose last entry is empty
- **THEN** the session records the peer address

### Requirement: Sessions do not survive a restart
Unless session persistence is configured, sessions and sign-in attempts SHALL be held in memory only, and after the server restarts every earlier session cookie MUST be treated as naming no session. Sign-in attempts MUST NOT survive a restart even with persistence.

#### Scenario: Restart with a persistent store
- **GIVEN** a server with a state file, persistence off, and a signed-in browser
- **WHEN** the server is stopped and started again with the same configuration and state file
- **THEN** the user account still exists and the browser is treated as not signed in

#### Scenario: Sign-in in progress with persistence
- **GIVEN** persistence on and a browser that has entered a correct password for `bob`, who must still give a TOTP code
- **WHEN** the server restarts and the browser posts a valid TOTP code for the old sign-in attempt
- **THEN** the sign-in is not completed and the browser is sent back to start over

### Requirement: Persistence is a setting that needs a data directory
The system SHALL keep sessions and refresh tokens across restarts only when `sessions.persist` is true. A configuration that sets it together with `in_memory` MUST be refused with an error naming both settings.

#### Scenario: Setting loaded
- **GIVEN** a configuration with `"sessions": {"persist": true}` and a data directory
- **WHEN** it is loaded
- **THEN** loading succeeds with persistence on

#### Scenario: Persistence in memory refused
- **GIVEN** a configuration with `"sessions": {"persist": true}` and `"in_memory": true`
- **WHEN** it is loaded
- **THEN** loading fails with an error naming `sessions.persist` and `in_memory`

### Requirement: Sessions and refresh tokens survive a restart
With persistence on, a session or refresh token that has not expired or ended SHALL still be valid after the server is stopped and started with the same data directory, with the same user, sign-in methods and expiry. Sign-ins in progress, authorization codes and pending app requests MUST NOT survive a restart.

#### Scenario: Signed-in browser after a restart
- **GIVEN** persistence on and a browser signed in as `alice` with a password and TOTP
- **WHEN** the server restarts and the browser starts an authorization request
- **THEN** the client receives a code without a sign-in page, and the ID token has `amr` `["pwd","otp","mfa"]` and the original `auth_time`

#### Scenario: Refresh token after a restart
- **GIVEN** persistence on and a refresh token issued to client `web`
- **WHEN** the server restarts and `web` redeems the refresh token
- **THEN** the response is 200 with new tokens, and the old refresh token is refused afterwards

#### Scenario: Code from before a restart
- **GIVEN** persistence on and an authorization code issued but not redeemed
- **WHEN** the server restarts and the client redeems the code
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Expired session dropped
- **GIVEN** persistence on, `tokens.session_ttl` of 1 second and a signed-in browser
- **WHEN** the server restarts after the session has expired
- **THEN** the browser is not signed in and the sessions file no longer holds the session

### Requirement: Ended sessions and tokens stay ended
With persistence on, a session or refresh token that was ended before a restart MUST NOT be valid after it: by logout, by an administrator revoking the session, by revoking all of a user's sessions or signing out everywhere, by token revocation, by rotation of a refresh token, or because its user was deleted, or disabled under a profile that ends a disabled user's refresh tokens, also while the server was stopped and after the user is enabled again.

#### Scenario: Logout before a restart
- **GIVEN** persistence on and a browser that signed in and then logged out
- **WHEN** the server restarts and the old session cookie is sent
- **THEN** the browser is not signed in

#### Scenario: Revoked before a restart
- **GIVEN** persistence on, a session revoked by an administrator and a refresh token revoked at the revocation endpoint
- **WHEN** the server restarts
- **THEN** the session cookie names no session and the refresh token is refused

#### Scenario: User disabled while stopped
- **GIVEN** persistence on, `seed_mode` `overwrite` and a browser signed in as `alice`
- **WHEN** the server is stopped, `alice` is marked `disabled` in the configuration, and the server starts again
- **THEN** the browser is not signed in and her refresh tokens are refused

#### Scenario: User enabled again after being disabled while stopped
- **GIVEN** no emulation profile, persistence on, `seed_mode` `overwrite`, a refresh token for `alice`, and a restart with `alice` marked `disabled` in the configuration
- **WHEN** the server is stopped again, `disabled` is removed for `alice`, the server starts, and the refresh token is used
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Enabled again under a profile that keeps refresh tokens
- **GIVEN** the Entra profile, persistence on, `seed_mode` `overwrite`, a refresh token for `alice`, and a restart with `alice` marked `disabled`
- **WHEN** the refresh token is used, then the server restarts with `disabled` removed and it is used again
- **THEN** the first answer is 400 `invalid_grant` and the second 200

#### Scenario: Disabled before a restart
- **GIVEN** no emulation profile, persistence on and a refresh token for `alice`, after which an administrator disables `alice` and enables her again
- **WHEN** the server restarts and the refresh token is used
- **THEN** the response is 400 `invalid_grant`

#### Scenario: User's sessions revoked before a restart
- **GIVEN** the Entra profile, persistence on, a browser signed in as `alice` and a refresh token for her, after which the test API revokes `alice`'s sessions
- **WHEN** the server restarts, `alice` is disabled and enabled again, and the old session cookie and the refresh token are used
- **THEN** the browser is not signed in and the refresh token gets 400 `invalid_grant`

### Requirement: The sessions file is private and never overwritten when damaged
With persistence on, the system SHALL keep sessions and refresh tokens in a file in the data directory, readable and writable only by its owner, replaced atomically on every write. If that file exists but cannot be read as sessions, the server MUST refuse to start, with an error naming the file, and MUST leave the file as it is.

#### Scenario: File mode
- **GIVEN** persistence on
- **WHEN** a user signs in
- **THEN** the sessions file exists in the data directory with mode 0600

#### Scenario: Damaged file
- **GIVEN** persistence on and a sessions file containing `{not json`
- **WHEN** the server starts
- **THEN** it fails with an error naming the file, and the file still contains `{not json`

#### Scenario: Persistence off
- **GIVEN** persistence off and a data directory
- **WHEN** a user signs in and the server restarts
- **THEN** no sessions file was written and the browser is not signed in

### Requirement: A start applies the configuration's user changes to persisted sessions
With persistence on, a start that changes a user through the configuration file SHALL end that user's persisted sessions and tokens as the same change in the admin UI does: a changed password revokes public clients' refresh tokens under the Entra profile, and a disabled user's sessions are removed. The start MUST NOT send logout notifications, and MUST keep what belongs to users it did not change.

#### Scenario: Password changed by the configuration under the Entra profile
- **GIVEN** the Entra profile, persistence on, `seed_mode` `overwrite`, and refresh tokens for `alice` of public client `cli` and confidential client `web`
- **WHEN** the server restarts with a new password for `alice` in the configuration and each client refreshes at the tenant token endpoint
- **THEN** `cli` gets 400 `invalid_grant` with `error_codes` `[50173]` and `web` gets 200

#### Scenario: Admin password changed by the configuration
- **GIVEN** the Entra profile, persistence on, and a refresh token of public client `cli` for the admin
- **WHEN** the server restarts with a new password in the admin block and `cli` refreshes
- **THEN** the response is 400 `invalid_grant` with `error_codes` `[50173]`

#### Scenario: Unchanged password
- **GIVEN** the Entra profile, persistence on, `seed_mode` `overwrite`, and a refresh token for `alice` of public client `cli`
- **WHEN** the server restarts with the same configuration and `cli` refreshes
- **THEN** the response is 200

#### Scenario: Password changed by the configuration without a profile
- **GIVEN** no emulation profile, persistence on, `seed_mode` `overwrite`, and a refresh token for `alice` of public client `cli`
- **WHEN** the server restarts with a new password for `alice` and `cli` refreshes
- **THEN** the response is 200

#### Scenario: Disabled user's sessions removed at a start
- **GIVEN** persistence on, `seed_mode` `overwrite`, and a browser signed in as `alice` to client `web`, which has a back-channel logout URI
- **WHEN** the server restarts with `alice` marked `disabled` in the configuration
- **THEN** the sessions file no longer holds her session, the browser is not signed in, and `web` received no logout token

### Requirement: A user created again inherits no sessions
With persistence on, a user created at a start under an ID that persisted sessions or tokens name MUST NOT inherit those issued before the user's creation. Refresh tokens saved without an issue time SHALL still load.

#### Scenario: User created again under the same ID
- **GIVEN** persistence on, `alice` seeded with a fixed `id`, a browser signed in as `alice` and a refresh token for her
- **WHEN** the server is stopped, the store file is removed, and the server starts, creating `alice` again under the same ID
- **THEN** the browser is not signed in, the refresh token gets 400 `invalid_grant`, and the sessions file holds neither

#### Scenario: Refresh token without an issue time
- **GIVEN** persistence on and a sessions file whose refresh token for `alice` has no issue time, as written before issue times were saved
- **WHEN** the server starts and the refresh token is used
- **THEN** the response is 200

### Requirement: Logout ends the browser's session
The system SHALL end the browser's session at `/logout`, by GET or POST, once the request is confirmed (see "IdPify's own sign-out asks first"), clear the session and sign-in cookies, and show a "Signed out" page when no return address was asked for. Logging out without a session MUST be harmless.

#### Scenario: Plain logout
- **GIVEN** a signed-in browser
- **WHEN** it requests `GET /logout` and confirms on the page it gets
- **THEN** the response is 200 with a "Signed out" page and the session no longer exists

#### Scenario: Logout without a session (logout)
- **GIVEN** a browser with no session
- **WHEN** it requests `GET /logout`
- **THEN** the response is 200 with a "Signed out" page

#### Scenario: Logout by POST
- **GIVEN** a signed-in browser
- **WHEN** it posts to `/logout` and confirms on the page it gets
- **THEN** the session no longer exists

### Requirement: The browser returns only to a registered post-logout URI
With `post_logout_redirect_uri`, the system SHALL redirect the browser there after logout, adding `state` when one was sent, only when that exact URI is registered for the client. The client is the one named by `client_id`, or otherwise the audience of a valid `id_token_hint`. An explicit `client_id` takes precedence over the hint.

#### Scenario: Client named by client_id
- **GIVEN** a signed-in browser and a client with a registered post-logout URI
- **WHEN** it requests `/logout` with that `client_id` and `post_logout_redirect_uri`
- **THEN** the session ends and the response is a redirect to exactly that URI

#### Scenario: Client named by the ID token hint
- **GIVEN** an ID token issued to a client with a registered post-logout URI
- **WHEN** the browser requests `/logout` with `id_token_hint`, that `post_logout_redirect_uri` and `state=a b`
- **THEN** the session ends and the response is a redirect to that URI with `state=a+b`

#### Scenario: client_id overrides the hint
- **GIVEN** an ID token issued to one client and a URI registered only for that client
- **WHEN** the browser requests `/logout` with that hint, that URI and the `client_id` of another client
- **THEN** the response is 400 saying the URI is not registered

### Requirement: Logout is not an open redirect
When `post_logout_redirect_uri` is not registered for the identified client, or no client can be identified, the system MUST still end the session, MUST NOT redirect, and SHALL answer 400 explaining that the URI is not registered.

#### Scenario: Unregistered URI
- **WHEN** the browser requests `/logout` with a known `client_id` and a `post_logout_redirect_uri` that is not registered for it
- **THEN** the response is 400 with no `Location` header and the session no longer exists

#### Scenario: Unknown or missing client
- **WHEN** the browser requests `/logout` with a `post_logout_redirect_uri` and an unknown `client_id`, or neither `client_id` nor `id_token_hint`
- **THEN** the response is 400 with no `Location` header and the session no longer exists

#### Scenario: Invalid ID token hint
- **WHEN** the browser requests `/logout` with a `post_logout_redirect_uri` and an `id_token_hint` that is garbage or whose signature does not verify
- **THEN** the response is 400 with no `Location` header and the session no longer exists

### Requirement: Clients can set a back-channel logout URI
A client SHALL accept `backchannel_logout_uri` and `backchannel_logout_session_required` from the configuration, the admin client form and dynamic registration, and registration SHALL return them. The URI MUST be an absolute `http` or `https` URI without a fragment; otherwise loading fails naming the field, the form answers 400 and registration answers 400 `invalid_client_metadata`. Discovery SHALL state that back-channel logout with sessions is supported.

#### Scenario: Set in the configuration (back-channel)
- **GIVEN** client `web` configured with `backchannel_logout_uri` `http://app.test/bcl` and `backchannel_logout_session_required` `true`
- **WHEN** the server starts and an administrator opens the client's page
- **THEN** the page shows that URI and the setting as on

#### Scenario: Set through registration (back-channel)
- **GIVEN** registration is enabled
- **WHEN** an app registers with `backchannel_logout_uri` `http://app.test/bcl` and `backchannel_logout_session_required` `true`
- **THEN** the answer is 201 and carries both values, and reading the registration returns them

#### Scenario: Invalid URI (back-channel)
- **WHEN** the URI is `/bcl`, `ftp://app.test/bcl` or `http://app.test/bcl#x`, in the configuration, the admin form or a registration
- **THEN** loading fails naming `backchannel_logout_uri`, the form answers 400 naming the problem, and registration answers 400 `invalid_client_metadata`, and nothing is saved

#### Scenario: Advertised in discovery (back-channel)
- **WHEN** a client reads the discovery document, at the root or an Entra tenant path
- **THEN** `backchannel_logout_supported` and `backchannel_logout_session_supported` are `true`

### Requirement: Ending a session notifies its clients
When a session ends through logout at the identity provider, a SAML LogoutRequest, an administrator revoking it, an administrator disabling or deleting its user, or a revocation of all of its user's sessions, the system SHALL POST a logout token to the back-channel logout URI of each client that received a code in that session, before answering the request that ended it. Clients without a URI or not used in that session MUST NOT be called.

#### Scenario: Logout at the identity provider (back-channel)
- **GIVEN** a browser that signed in to clients `web` and `api`, both with back-channel logout URIs
- **WHEN** it requests `GET /logout`
- **THEN** before the response arrives, each URI has received one POST with content type `application/x-www-form-urlencoded` and a `logout_token` parameter

#### Scenario: Client not used in the session (back-channel)
- **GIVEN** a browser that signed in to `web` only, and client `other` with a back-channel logout URI
- **WHEN** it requests `GET /logout`
- **THEN** `web`'s URI receives a logout token and `other`'s receives nothing

#### Scenario: Administrator revokes the session
- **GIVEN** a user signed in to `web`, which has a back-channel logout URI
- **WHEN** an administrator revokes that session
- **THEN** `web`'s URI has received a logout token when the redirect to `/admin/sessions?msg=revoked` arrives

#### Scenario: User disabled or deleted
- **GIVEN** a user signed in to `web`, which has a back-channel logout URI
- **WHEN** an administrator saves the user as disabled, or deletes the user
- **THEN** `web`'s URI has received a logout token for the user's session, and the session no longer exists

#### Scenario: Logout started by a SAML provider (back-channel)
- **GIVEN** a browser signed in to SAML provider `sp` and OIDC client `web` with a back-channel logout URI
- **WHEN** `sp` sends a LogoutRequest that ends the session
- **THEN** `web`'s URI receives a logout token

#### Scenario: Reset sends nothing
- **GIVEN** the test API on and a user signed in to `web`, which has a back-channel logout URI
- **WHEN** the test API resets
- **THEN** `web`'s URI receives nothing

#### Scenario: All of a user's sessions revoked
- **GIVEN** `alice` signed in to `web`, which has a back-channel logout URI, in two browsers
- **WHEN** an administrator revokes all of `alice`'s sessions
- **THEN** `web`'s URI has received one logout token for each session when the redirect arrives

#### Scenario: Unreachable client during a revocation of all sessions
- **GIVEN** `alice` signed in to `web`, whose back-channel logout URI refuses connections
- **WHEN** the test API revokes `alice`'s sessions
- **THEN** the response is 200 with `web`'s name under `backchannel.unconfirmed`, and `alice`'s session no longer exists

### Requirement: The logout token identifies the user and the session
The logout token SHALL be a JWT signed like ID tokens, with `typ` `logout+jwt`, `iss` the OIDC issuer, `aud` the client, `iat`, `exp` at most two minutes later, a unique `jti`, `events` holding `http://schemas.openid.net/event/backchannel-logout` with an empty object, `sub` the user and `sid` the session's `sid` as given in its ID tokens. It MUST NOT contain `nonce`.

#### Scenario: Logout token claims
- **GIVEN** a browser that signed in to `web` and received an ID token
- **WHEN** it logs out and `web` receives the logout token
- **THEN** the token verifies with the key in the JWKS, its header `typ` is `logout+jwt`, `iss` is the ID token's `iss`, `aud` is `web`, `sub` and `sid` equal the ID token's, `events` holds the back-channel logout event, `exp` is at most 120 seconds after `iat`, and it has no `nonce`

#### Scenario: Each client gets its own token
- **GIVEN** a browser that signed in to `web` and `api`, both with back-channel logout URIs
- **WHEN** it logs out
- **THEN** `web`'s token has `aud` `web`, `api`'s has `aud` `api`, and their `jti` values differ

#### Scenario: Tenant issuer (back-channel)
- **GIVEN** Entra tenant ID `T` and a browser signed in to `web`
- **WHEN** it logs out
- **THEN** the logout token's `iss` is `{issuer}/T/v2.0`

### Requirement: Delivery is reported, not retried
A client SHALL count as signed out only when its URI answers with a 2xx status within five seconds. A redirect MUST NOT be followed and counts as not confirmed, and nothing is retried. The session MUST end regardless. The signed-out page SHALL list each notified client as signed out or not confirmed, a SAML provider that started the logout SHALL get `PartialLogout` if one did not confirm, and an admin revocation SHALL say so.

#### Scenario: Client confirms
- **GIVEN** a browser signed in to `web`, whose URI answers 200
- **WHEN** it requests `GET /logout`
- **THEN** the response is 200 and the page lists `web` as signed out

#### Scenario: Client does not confirm
- **GIVEN** a browser signed in to `web`, whose URI answers 500, or 302 to another URL, or is not reachable
- **WHEN** it requests `GET /logout`
- **THEN** the response is 200, the page lists `web` as not confirmed, the session no longer exists, the redirect target receives nothing, and the URI was called once

#### Scenario: Client too slow
- **GIVEN** a browser signed in to `web`, whose URI does not answer within the timeout
- **WHEN** it requests `GET /logout`
- **THEN** the response arrives shortly after the timeout and lists `web` as not confirmed

#### Scenario: Partial logout reported to a SAML provider
- **GIVEN** a browser signed in to SAML provider `sp` and to `web`, whose URI answers 500
- **WHEN** `sp` sends a LogoutRequest that ends the session
- **THEN** `sp` receives `Success` with `PartialLogout`

#### Scenario: Revocation not confirmed
- **GIVEN** a user signed in to `web`, whose URI answers 500
- **WHEN** an administrator revokes the session
- **THEN** the browser is redirected to `/admin/sessions?msg=revoked-unconfirmed` and the session no longer exists

### Requirement: Logout tokens can be broken on purpose
A client's fault SHALL accept `logout_expired`, `logout_wrong_audience`, `logout_wrong_issuer`, `logout_bad_signature` and `logout_nonce`, which break only that client's logout tokens: already expired, another `aud`, another `iss`, a signature that does not verify, or a `nonce` present. Its ID and access tokens MUST stay correct, and the existing faults MUST NOT change logout tokens.

#### Scenario: Broken logout tokens
- **GIVEN** client `web` with each of the five logout faults in turn
- **WHEN** a browser that signed in to `web` logs out
- **THEN** the logout token is respectively expired with a valid signature, has another `aud`, has another `iss`, does not verify with the JWKS key, or has a `nonce`

#### Scenario: Sign-in tokens unaffected
- **GIVEN** client `web` with fault `logout_bad_signature`
- **WHEN** a user signs in to `web`
- **THEN** the ID and access tokens verify and have the right `iss`, `aud`, `nonce` and lifetime

#### Scenario: Token faults leave logout tokens alone
- **GIVEN** client `web` with fault `bad_signature`
- **WHEN** a browser that signed in to `web` logs out
- **THEN** the logout token verifies with the JWKS key

### Requirement: Clients can set a front-channel logout URI
A client SHALL accept `frontchannel_logout_uri` and `frontchannel_logout_session_required` from the configuration, the admin client form and dynamic registration, and registration SHALL return them. The URI MUST be absolute `http` or `https` with a host of letters, digits, dots and hyphens or an IP address, an optional port, and no user info or fragment; otherwise loading fails naming the field, the form answers 400 and registration 400 `invalid_client_metadata`.

#### Scenario: Set in the configuration (front-channel)
- **GIVEN** client `web` configured with `frontchannel_logout_uri` `http://app.test/fcl?x=1` and `frontchannel_logout_session_required` `true`
- **WHEN** the server starts and an administrator opens the client's page
- **THEN** the page shows that URI and the setting as on

#### Scenario: Set through registration (front-channel)
- **GIVEN** registration is enabled
- **WHEN** an app registers with `frontchannel_logout_uri` `https://app.test/fcl` and `frontchannel_logout_session_required` `true`
- **THEN** the answer is 201 and carries both values, and reading the registration returns them

#### Scenario: Invalid URI (front-channel)
- **WHEN** the URI is `/fcl`, `ftp://app.test/fcl`, `http://app.test/fcl#x`, `http://user:pw@app.test/fcl` or `http://app.test;script-src/fcl`, in the configuration, the admin form or a registration
- **THEN** loading fails naming `frontchannel_logout_uri`, the form answers 400 naming the problem, registration answers 400 `invalid_client_metadata`, and nothing is saved

#### Scenario: Advertised in discovery (front-channel)
- **WHEN** a client reads the discovery document, at the root or an Entra tenant path
- **THEN** `frontchannel_logout_supported` and `frontchannel_logout_session_supported` are `true`

### Requirement: The signed-out page loads each client's front-channel URI
When a browser's session ends through logout at the identity provider or a SAML LogoutRequest, the last page of the logout SHALL hold one hidden, sandboxed frame per client the session served that has a front-channel URI, loading that URI. Clients without a URI or not used in the session MUST get no frame, and sessions ended without the user's browser MUST load nothing.

#### Scenario: Logout at the identity provider (front-channel)
- **GIVEN** a browser that signed in to clients `web` and `app2`, both with front-channel URIs
- **WHEN** it requests `GET /logout`
- **THEN** the response is 200, the page holds two frames whose `src` are the two URIs, each with the `sandbox` attribute `allow-scripts allow-same-origin` and the hiding class, and the page lists both clients as "Notified"

#### Scenario: Client not used in the session (front-channel)
- **GIVEN** a browser that signed in to `web` only, and client `other` with a front-channel URI
- **WHEN** it requests `GET /logout`
- **THEN** the page holds a frame for `web` and none for `other`

#### Scenario: No browser
- **GIVEN** a user signed in to `web`, which has a front-channel URI
- **WHEN** an administrator revokes the session
- **THEN** the administrator's page holds no frame

#### Scenario: Logout without a session (front-channel)
- **GIVEN** a browser with no session
- **WHEN** it requests `GET /logout`
- **THEN** the page holds no frame and its content security policy has no `frame-src`

### Requirement: Frame URLs carry the issuer and session when asked
For a client with `frontchannel_logout_session_required`, the frame URL SHALL be the URI with `iss` (the OIDC issuer) and `sid` (the session's `sid`, as in its ID tokens) added to the query, keeping the URI's own parameters. Without the setting, the URL MUST be the URI unchanged.

#### Scenario: Session required
- **GIVEN** client `web` with `frontchannel_logout_uri` `http://app.test/fcl?x=1` and the session setting on, and a browser whose ID token for `web` has `sid` `S`
- **WHEN** the browser logs out
- **THEN** the frame URL has `x=1`, `iss` the OIDC issuer and `sid` `S` in its query

#### Scenario: Tenant issuer (front-channel)
- **GIVEN** Entra tenant ID `T` and client `web` with the session setting on
- **WHEN** the browser logs out at `/T/oauth2/v2.0/logout`
- **THEN** the frame URL's `iss` is `{issuer}/T/v2.0`

#### Scenario: Session not required
- **GIVEN** client `web` with `frontchannel_logout_uri` `http://app.test/fcl` and the session setting off
- **WHEN** the browser logs out
- **THEN** the frame URL is exactly `http://app.test/fcl`

### Requirement: Only the frames' origins are added to the content security policy
A response holding frames SHALL carry a content security policy whose `frame-src` lists exactly the frames' origins, with every other directive as on other pages. Every response without frames MUST keep the policy it has today.

#### Scenario: Policy with frames
- **GIVEN** a browser signed in to `web` (`http://app.test:8081/fcl`) and `app2` (`https://other.test/fcl`), both with front-channel URIs
- **WHEN** it logs out
- **THEN** the `Content-Security-Policy` has `frame-src http://app.test:8081 https://other.test`, still has `script-src 'self'`, `style-src 'self'` and `frame-ancestors 'none'` and no `unsafe-inline`, and the page has no inline script, style or event handler

#### Scenario: Other pages unchanged
- **GIVEN** a server with clients that have front-channel URIs
- **WHEN** the login page, the account page and a signed-out page without frames are requested
- **THEN** none of their policies has `frame-src`

### Requirement: A logout that continues elsewhere shows the frames first
When the logout would end with a redirect to a `post_logout_redirect_uri` or with an answer to a SAML service provider, and there are frames, the system SHALL first answer 200 with a page holding the frames and a "Continue" button to `/logout/continue`, which then sends the same redirect or answer. A continue link that is unknown, expired or already used MUST get 400 and send nothing.

#### Scenario: Post-logout redirect
- **GIVEN** a browser signed in to `web`, which has a front-channel URI and a registered post-logout URI
- **WHEN** it requests `/logout` with that `client_id`, `post_logout_redirect_uri` and `state=s1`, then follows the page's continue link
- **THEN** the first response is 200 with the frame and the continue link, and the second is a redirect to the post-logout URI with `state=s1`

#### Scenario: Logout started by a SAML provider (front-channel)
- **GIVEN** a browser signed in to SAML provider `sp` and client `web` with a front-channel URI
- **WHEN** `sp` sends a LogoutRequest that ends the session and the browser follows the continue link of the page it gets
- **THEN** that page held `web`'s frame, and the continue link answers `sp` with a LogoutResponse `Success` without `PartialLogout`, `InResponseTo` its request

#### Scenario: Continue link used twice or invented
- **GIVEN** a continue link that was followed once
- **WHEN** it is followed again, or `/logout/continue` is requested with a made-up state
- **THEN** each response is 400 saying the sign-out already finished or expired, with no `Location` header

#### Scenario: No frames, no extra page
- **GIVEN** a browser signed in to a client without a front-channel URI, which has a registered post-logout URI
- **WHEN** it requests `/logout` with that `client_id` and `post_logout_redirect_uri`
- **THEN** the response is a redirect to that URI, as without this feature

### Requirement: Front-channel and back-channel logout work together
A client with both a back-channel and a front-channel URI SHALL get both: the back-channel logout token before the page is answered, and a frame on the page. The page MUST list front-channel clients as "Notified", separate from confirmed and unconfirmed ones, and a front-channel client MUST NOT make a SAML answer `PartialLogout`.

#### Scenario: Both URIs
- **GIVEN** client `web` with a back-channel and a front-channel URI, and a browser signed in to it
- **WHEN** the browser requests `GET /logout`
- **THEN** the back-channel URI has received one logout token before the response arrives, and the page holds `web`'s frame and lists `web` as signed out and as notified

#### Scenario: Back-channel failure next to a frame
- **GIVEN** client `web` with a front-channel URI, client `api` with a back-channel URI that answers 500, and a browser signed in to both
- **WHEN** the browser logs out
- **THEN** the page lists `api` as not confirmed and `web` as notified, and holds `web`'s frame

### Requirement: Front-channel requests can be broken on purpose
A client with fault `frontchannel_wrong_iss` SHALL get a frame URL whose `iss` is the issuer followed by `/wrong-issuer`, and with `frontchannel_wrong_sid` one whose `sid` belongs to no session, whether or not the session setting is on. Tokens issued to such a client MUST be unaffected.

#### Scenario: Broken frame URLs
- **GIVEN** client `web` with fault `frontchannel_wrong_iss`, and client `web2` with `frontchannel_wrong_sid`, both with front-channel URIs and the session setting off
- **WHEN** a browser signed in to both logs out
- **THEN** `web`'s frame URL has `iss` `{issuer}/wrong-issuer` and the right `sid`, and `web2`'s has the right `iss` and a `sid` that is not the session's

#### Scenario: Sign-in unaffected
- **GIVEN** client `web` with fault `frontchannel_wrong_sid`
- **WHEN** it completes the code flow
- **THEN** its ID token is valid and has the session's `sid`

#### Scenario: Unknown front-channel fault name
- **WHEN** the configuration sets a client's fault to `frontchannel_bad`
- **THEN** loading fails naming the fault and the accepted values

### Requirement: IdPify's own sign-out asks first
At `/logout`, a request that is neither a POST with the session's CSRF token nor carries an `id_token_hint` that is a valid ID token of the browser's session (its `sid`) MUST NOT end the session: the answer SHALL be a 200 "Sign out?" page whose form posts the request's parameters back with the token. Other methods MUST get 405. Emulation profiles' sign-out paths, and Cognito's parameters at `/logout`, SHALL keep their provider's rules.

#### Scenario: Sign-out without a hint asks first
- **GIVEN** a signed-in browser
- **WHEN** it requests `GET /logout`
- **THEN** the response is 200 with a "Sign out?" page holding a CSRF token, and the browser is still signed in

#### Scenario: Sign-out without a valid CSRF token
- **GIVEN** a signed-in browser
- **WHEN** it posts to `/logout` with a wrong `csrf`
- **THEN** the response is the "Sign out?" page and the browser is still signed in

#### Scenario: Sign-out with the session's CSRF token
- **GIVEN** a signed-in browser
- **WHEN** it posts to `/logout` with the session's CSRF token
- **THEN** the browser is signed out

#### Scenario: Sign-out with the session's ID token
- **GIVEN** a browser signed in to `web`, with the ID token of that session, and another browser of the same user
- **WHEN** the other browser requests `/logout` with that `id_token_hint`, and then the first one does
- **THEN** the other browser gets the "Sign out?" page and stays signed in, and the first one is signed out at once

#### Scenario: Sign-out methods
- **WHEN** a client sends `PUT /logout`
- **THEN** the response is 405

#### Scenario: Provider sign-out paths unchanged
- **GIVEN** Entra tenant ID `T` and a signed-in browser
- **WHEN** it requests `GET /T/oauth2/v2.0/logout`
- **THEN** the browser is signed out at once

### Requirement: A password change ends the user's other sessions
A user changing their password on the account page MUST end every other session of that user, keeping the one that made the change. An administrator setting a user's password (admin form, `PATCH /test/users/{username}`) MUST end every session of that user but the administrator's own, and a start that changes a password through the configuration MUST remove the user's saved sessions. Ended sessions' apps SHALL be told as at sign-out, except at a start.

#### Scenario: The user changes the password
- **GIVEN** two browsers signed in as `alice` and one as `bob`
- **WHEN** one of `alice`'s browsers changes her password on the account page
- **THEN** that browser stays signed in, her other browser is signed out, and `bob` stays signed in

#### Scenario: An administrator sets the password
- **GIVEN** a browser signed in as `alice`
- **WHEN** an administrator sets her password on the admin form
- **THEN** her browser is signed out and the administrator stays signed in, and a later save without a password ends nothing

#### Scenario: The test API sets the password
- **GIVEN** a browser signed in as `alice`
- **WHEN** the test API sets her password
- **THEN** her browser is signed out

#### Scenario: The configuration changes the password
- **GIVEN** persisted sessions of `alice` and `bob` and `seed_mode` `overwrite`
- **WHEN** the server starts with a new password for `alice` in the configuration
- **THEN** `alice` has no session and `bob` keeps his

### Requirement: Every cache is swept
The periodic sweep MUST drop the expired entries of every in-memory cache of the server, so no cache grows with entries that can no longer be used.

#### Scenario: Every cache is swept
- **GIVEN** an entry in the userinfo claims cache and an unused test sign-in link, each with a lifetime of one minute
- **WHEN** the clock moves two minutes and the sweep runs
- **THEN** both caches are empty, and every cache field of the server is named in the sweep
