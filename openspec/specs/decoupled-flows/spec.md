# decoupled-flows Specification

## Purpose
Sign-in without a redirect on the device that asks: the device authorization grant (RFC 8628) and Client-Initiated Backchannel Authentication (CIBA).

## Requirements
### Requirement: The device flow is off unless enabled
The device flow SHALL be available only when `device_flow.enabled` is true. When it is off, its endpoints MUST answer 404, discovery MUST NOT mention it, and the device code grant MUST be refused with `unsupported_grant_type`. `device_flow.interval` (default 5 seconds) MUST be at least 1 second and `device_flow.code_lifetime` (default 15 minutes) MUST be longer than the interval, or loading fails naming the setting.

#### Scenario: Flow off
- **GIVEN** no `device_flow` block
- **WHEN** a client posts to `/device_authorization`, a browser opens `/device`, and a client sends `grant_type=urn:ietf:params:oauth:grant-type:device_code` to the token endpoint
- **THEN** the responses are 404, 404 and 400 `unsupported_grant_type`, and discovery has no `device_authorization_endpoint`

#### Scenario: Invalid timing settings
- **WHEN** `device_flow.interval` is `500ms`, or `device_flow.code_lifetime` is `5s` with an interval of `5s`
- **THEN** loading fails naming `device_flow.interval`, or `device_flow.code_lifetime`

### Requirement: A client requests a device code
With the flow on, `POST /device_authorization` SHALL authenticate the client as the token endpoint does and answer 200 JSON with a single-use `device_code`, a `user_code` of 8 letters from `BCDFGHJKLMNPQRSTVWXZ` shown as `XXXX-XXXX`, `verification_uri` `{issuer}/device`, `verification_uri_complete` carrying the user code, `expires_in`, `interval` and a `message` for the user. A failed client authentication MUST answer 401 `invalid_client` and create no code.

#### Scenario: Device code issued
- **GIVEN** the device flow on with default settings and public client `cli`
- **WHEN** `cli` posts `client_id=cli&scope=openid profile offline_access` to `/device_authorization`
- **THEN** the response is 200 with a `device_code`, a `user_code` matching `^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`, `verification_uri` `{issuer}/device`, `verification_uri_complete` `{issuer}/device?user_code=<user_code>`, `expires_in` 900, `interval` 5 and a `message` that contains the URI and the user code

#### Scenario: Client authentication fails
- **GIVEN** the device flow on and confidential client `web`
- **WHEN** `web` posts to `/device_authorization` without its secret or with a wrong one, or an unknown `client_id` is sent
- **THEN** each response is 401 `invalid_client` and no user code is accepted on `/device` afterwards

### Requirement: The user enters the code and signs in
`GET /device` SHALL show a form for the user code, prefilled from `user_code` in the query. A submitted code MUST be matched ignoring letter case, spaces and dashes. A known, unexpired, unanswered code SHALL lead through sign-in with the MFA policy of the client and the user, and with `acr_values=mfa` from the device request, including enrollment and step-up as in the browser flow. Any other code MUST show the form again with status 400 and an error.

#### Scenario: Code entered and sign-in
- **GIVEN** a device code for client `cli` and a browser without a session
- **WHEN** the browser submits the user code in lower case without the dash and `alice` signs in with her password
- **THEN** the browser reaches the confirmation page for `cli` showing the user code

#### Scenario: Wrong or expired code
- **WHEN** the browser submits `BBBB-BBBB` that was never issued, a code past its lifetime, or a code already answered
- **THEN** each response is 400 with the code form and an error saying the code is not valid or has expired, and no sign-in starts

#### Scenario: Second factor required
- **GIVEN** client `cli` with MFA policy `required`, `alice` with TOTP enrolled, and a browser with a password-only session for `alice`
- **WHEN** the browser submits a device code for `cli`
- **THEN** the browser is sent to the second-factor step before the confirmation page, and the tokens later issued for that code have `amr` containing `otp` and `acr` `mfa`

#### Scenario: MFA requested by the device
- **GIVEN** client `cli` with MFA policy `optional` and a browser with a password-only session for `alice`, who has TOTP enrolled
- **WHEN** the device code was requested with `acr_values=mfa` and the browser submits it
- **THEN** the browser is sent to the second-factor step before the confirmation page

### Requirement: The user confirms the device
After sign-in the system SHALL show a confirmation page naming the app and the user code, bound to the session that signed in, with Allow and Deny posted with the session's CSRF token. When the client asks for consent and the user's consent does not cover the requested scopes, the page MUST list them and Allow MUST store the consent. A post without a valid CSRF token or from another session MUST answer 403 and leave the code unanswered.

#### Scenario: Allow
- **GIVEN** `alice` signed in on the confirmation page for a device code of client `cli`
- **WHEN** she chooses Allow
- **THEN** the page says she can return to her device, and the code is approved for `alice`

#### Scenario: Deny
- **GIVEN** `alice` on the confirmation page for a device code
- **WHEN** she chooses Deny
- **THEN** the page says the sign-in was cancelled, and the code is denied

#### Scenario: Missing CSRF token
- **GIVEN** `alice` on the confirmation page for a device code
- **WHEN** Allow is posted without the CSRF token, or with the token of another session
- **THEN** the response is 403 and the device still receives `authorization_pending`

#### Scenario: Consent on the confirmation page
- **GIVEN** client `cli` set to ask for consent, and `alice` with no consent stored, on the confirmation page for a device code with `scope=openid email`
- **WHEN** the page is shown and she chooses Allow
- **THEN** the page listed "Sign you in" and "Your email address", and `alice` has a stored consent for `cli` covering `openid` and `email`

#### Scenario: Cancelled sign-in
- **GIVEN** a browser that submitted a device code and is on the sign-in page
- **WHEN** the user cancels the sign-in
- **THEN** the device receives `access_denied` at its next poll

### Requirement: The device polls the token endpoint
With the flow on, the token endpoint SHALL accept `grant_type=urn:ietf:params:oauth:grant-type:device_code` with `device_code` from the client that requested it and answer: `authorization_pending` before the user answers; `slow_down` when polled sooner than the interval after the previous poll, adding 5 seconds to that code's interval; `access_denied` after Deny; `expired_token` after the lifetime; the token response once after Allow. Every error MUST be 400.

#### Scenario: Pending then tokens (device)
- **GIVEN** a device code for public client `cli` with `scope=openid profile offline_access`
- **WHEN** `cli` polls before the user answers, and polls again after the interval once `alice` has chosen Allow
- **THEN** the first response is 400 `authorization_pending`, and the second is 200 with an ID token for `alice` with `aud` `cli`, an access token userinfo accepts, and a refresh token the token endpoint accepts

#### Scenario: Polling too fast
- **GIVEN** a device code with interval 5 seconds, polled once
- **WHEN** the client polls again 1 second later, and then 6 seconds after that
- **THEN** the second response is 400 `slow_down` and the third is 400 `slow_down` too, since the interval is now 10 seconds

#### Scenario: Denied
- **GIVEN** a device code the user denied
- **WHEN** the client polls
- **THEN** the response is 400 `access_denied` and no token is issued

#### Scenario: Expired
- **GIVEN** `device_flow.code_lifetime` `2s` and a device code nobody answered
- **WHEN** the client polls after 3 seconds
- **THEN** the response is 400 `expired_token`

#### Scenario: Code used twice or by another client
- **GIVEN** a device code for `cli` that was approved and redeemed
- **WHEN** `cli` polls with it again, or another client polls with a fresh approved code of `cli`
- **THEN** each response is 400 `invalid_grant` and no token is issued

#### Scenario: Client fault applies
- **GIVEN** client `cli` with the fault `expired` and an approved device code
- **WHEN** `cli` polls
- **THEN** the response is 200 and the ID token's `exp` is in the past

### Requirement: Discovery and Entra alias name the device endpoint
With the flow on, discovery SHALL list `device_authorization_endpoint` `{issuer}/device_authorization` and `urn:ietf:params:oauth:grant-type:device_code` in `grant_types_supported`. With an Entra tenant ID, `POST /{tenant}/oauth2/v2.0/devicecode` for the tenant ID, `common` and `organizations` SHALL behave like the root endpoint and the tenant discovery SHALL point to it; any other tenant segment MUST be 404.

#### Scenario: Discovery lists the device flow
- **GIVEN** the device flow on
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** `device_authorization_endpoint` is `{issuer}/device_authorization` and `grant_types_supported` contains `urn:ietf:params:oauth:grant-type:device_code`

#### Scenario: Device flow through the tenant authority
- **GIVEN** the device flow on and tenant ID `T`
- **WHEN** a public client reads `/T/v2.0/.well-known/openid-configuration`, posts `client_id`, `client_info=1` and `scope=openid profile offline_access` to `/T/oauth2/v2.0/devicecode`, `alice` approves the code, and the client polls `/T/oauth2/v2.0/token`
- **THEN** discovery's `device_authorization_endpoint` is `{issuer}/T/oauth2/v2.0/devicecode`, and the token response is 200 with an ID token whose `iss` is `{issuer}/T/v2.0` and which carries `oid` and `tid`

#### Scenario: Unknown tenant
- **GIVEN** the device flow on and tenant ID `T`
- **WHEN** a client posts to `/consumers/oauth2/v2.0/devicecode`
- **THEN** the response is 404

### Requirement: Reset drops device codes
`POST /test/reset` SHALL drop every pending, approved or denied device code. A device code from before the reset MUST be refused afterwards.

#### Scenario: Reset with a device code
- **GIVEN** the test API and the device flow on, and an approved device code
- **WHEN** the test API resets and the client polls with the code
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Reset that cannot be saved
- **GIVEN** an on-disk store that cannot be written and a pending device code
- **WHEN** the test API resets
- **THEN** the response is 500 and the device code still answers `authorization_pending`

### Requirement: CIBA is off unless enabled
CIBA SHALL be available only when `ciba.enabled` is true. When it is off, `/bc-authorize` and the account's sign-in requests pages MUST answer 404, discovery MUST NOT mention CIBA, the account navigation MUST NOT show "Sign-in requests", and the CIBA grant MUST be refused with `unsupported_grant_type`. `ciba.interval` (default 5 seconds) MUST be at least 1 second and `ciba.request_lifetime` (default 5 minutes) MUST be longer than the interval, or loading fails naming the setting.

#### Scenario: CIBA off
- **GIVEN** no `ciba` block
- **WHEN** a confidential client posts to `/bc-authorize`, a signed-in browser opens `/account/sign-in-requests`, and a client sends `grant_type=urn:openid:params:grant-type:ciba` to the token endpoint
- **THEN** the responses are 404, 404 and 400 `unsupported_grant_type`, and discovery has no `backchannel_authentication_endpoint`

#### Scenario: Invalid CIBA timing settings
- **WHEN** `ciba.interval` is `500ms`, or `ciba.request_lifetime` is `5s` with an interval of `5s`
- **THEN** loading fails naming `ciba.interval`, or `ciba.request_lifetime`

### Requirement: Clients choose a token delivery mode
A client SHALL accept the CIBA settings `backchannel_token_delivery_mode` (`poll` or `ping`), `backchannel_client_notification_endpoint`, `backchannel_user_code_parameter` and `backchannel_authentication_request_signing_alg` from the configuration, admin form and registration, which SHALL return them. Ping needs an `http(s)` endpoint without a fragment; the algorithm must be a client JWT one, with keys. Push mode is not supported. Invalid settings MUST be refused, saving nothing.

#### Scenario: Ping client in the configuration
- **GIVEN** client `bank` configured with `backchannel_token_delivery_mode` `ping` and `backchannel_client_notification_endpoint` `http://bank.test/cb`
- **WHEN** the server starts and an administrator opens the client's page
- **THEN** the page shows delivery mode "Ping" and that endpoint

#### Scenario: Ping client registered
- **GIVEN** CIBA and registration enabled
- **WHEN** an app registers with `grant_types` `["urn:openid:params:grant-type:ciba"]`, `backchannel_token_delivery_mode` `ping` and `backchannel_client_notification_endpoint` `http://bank.test/cb`
- **THEN** the answer is 201 and carries the grant type, the mode and the endpoint, and reading the registration returns them

#### Scenario: Invalid delivery settings
- **WHEN** the mode is `push`, or `ping` without an endpoint, or `ping` with endpoint `ftp://bank.test/cb` or `http://bank.test/cb#x`, or `backchannel_authentication_request_signing_alg` is `HS256`, or `RS256` on a client without keys, in the configuration, the admin form or a registration
- **THEN** loading fails naming the field, the form answers 400 naming the problem, registration answers 400 `invalid_client_metadata`, and nothing is saved

#### Scenario: User code and signing registered
- **GIVEN** CIBA and registration enabled
- **WHEN** an app registers with the CIBA grant type, `backchannel_user_code_parameter` `true`, `backchannel_authentication_request_signing_alg` `ES256` and `jwks` holding a P-256 key
- **THEN** the answer is 201 and carries both settings, and reading the registration returns them

### Requirement: A client starts a backchannel authentication request
With CIBA on, `POST /bc-authorize` SHALL authenticate the client as the token endpoint does and, for a valid request, answer 200 JSON with a single-use `auth_req_id`, `expires_in` (the request lifetime, or `requested_expiry` when given) and `interval`, and store a pending request for the named user. A failed client authentication MUST answer 401 `invalid_client`; a public client MUST get 400 `unauthorized_client`; neither creates a request.

#### Scenario: Request accepted
- **GIVEN** CIBA on with default settings, confidential poll client `bank` and user `alice`
- **WHEN** `bank` posts `scope=openid profile`, `login_hint=alice` and `binding_message=Order 4711` with its secret
- **THEN** the response is 200 with an `auth_req_id`, `expires_in` 300 and `interval` 5, and `alice`'s sign-in requests list one request from `bank` showing "Order 4711"

#### Scenario: Requested expiry
- **GIVEN** CIBA on and client `bank`
- **WHEN** `bank` sends a valid request with `requested_expiry=30`
- **THEN** the response is 200 with `expires_in` 30

#### Scenario: Client not allowed
- **GIVEN** CIBA on, confidential client `bank` and public client `cli`
- **WHEN** `bank` posts a request without its secret or with a wrong one, an unknown `client_id` is sent, or `cli` posts a request
- **THEN** the first three responses are 401 `invalid_client`, the last is 400 `unauthorized_client`, and `alice` has no sign-in requests

### Requirement: The request names exactly one known user
A request SHALL name its user with exactly one of `login_hint` (a username, or an email address in any letter case) or `id_token_hint` (an ID token this provider signed for the same client, even if expired). Neither or both, or a `login_hint_token`, MUST get 400 `invalid_request`; a hint naming no user or a disabled user, or an ID token that is forged or for another client, MUST get 400 `unknown_user_id`. No request is created then.

#### Scenario: Hint by email or ID token
- **GIVEN** CIBA on, client `bank`, and an expired ID token issued to `bank` for `alice`
- **WHEN** `bank` sends one request with `login_hint` set to `alice`'s email address in upper case, and another with that ID token as `id_token_hint`
- **THEN** both responses are 200 and both requests appear in `alice`'s sign-in requests

#### Scenario: Unknown or ambiguous user
- **GIVEN** CIBA on and client `bank`
- **WHEN** `bank` sends `login_hint=nobody`, a disabled user's username, an `id_token_hint` with a tampered signature, an ID token issued to another client, both `login_hint` and `id_token_hint`, no hint at all, or a `login_hint_token`
- **THEN** the first four responses are 400 `unknown_user_id`, the last three are 400 `invalid_request`, and no request is created

### Requirement: Request parameters are checked
The `scope` MUST contain `openid` (else 400 `invalid_scope`). `binding_message` MUST be at most 100 characters without control characters (else 400 `invalid_binding_message`). `requested_expiry` MUST be 1 to 3600 seconds, only a client with `backchannel_user_code_parameter` MAY send `user_code`, and a ping client MUST send a `client_notification_token` (else 400 `invalid_request`). Refused requests are not stored. `acr_values` containing `mfa` SHALL make the request need a second factor.

#### Scenario: Invalid parameters
- **GIVEN** CIBA on, poll client `bank` and ping client `pingbank`
- **WHEN** `bank` sends `scope=profile`; a `binding_message` of 101 characters or one with a line break; `requested_expiry=0` or `requested_expiry=abc`; a `user_code`; and `pingbank` sends a valid request without `client_notification_token`
- **THEN** the responses are 400 `invalid_scope`, 400 `invalid_binding_message` twice, and 400 `invalid_request` for the rest, and `alice` has no sign-in requests

### Requirement: The user sees their sign-in requests
With CIBA on, the account navigation SHALL show "Sign-in requests", a page listing the signed-in user's pending, unexpired requests, newest first, with the app name, the binding message and the time left, and no `auth_req_id`. A request for a user without a session SHALL wait until it is answered or expires. Other users' requests MUST NOT be listed, and without a session the page MUST send the browser to sign in.

#### Scenario: Only the user's own requests
- **GIVEN** pending requests from `bank` for `alice` and for `bob`
- **WHEN** `alice` opens Sign-in requests, and a browser without a session opens it
- **THEN** `alice` sees one request and no `auth_req_id` in the page, and the other browser is sent to the sign-in page

### Requirement: The user answers on the account page
Reviewing a request SHALL show the app and the binding message with Allow and Deny, posted with the session's CSRF token. A request of another user, or an unknown or answered one, MUST answer 404; an answer without a valid CSRF token MUST answer 403, and one without a session 401. A refused answer leaves the request pending.

#### Scenario: Allow on the account page
- **GIVEN** a pending request from `bank` for `alice` with binding message "Order 4711", and `alice` signs in afterwards in a browser
- **WHEN** she opens Sign-in requests, reviews the request and chooses Allow
- **THEN** the list showed `bank`'s name and "Order 4711", the result page says the app is signed in, and the list is empty afterwards

#### Scenario: Deny on the account page
- **GIVEN** `alice` reviewing a pending request from `bank`
- **WHEN** she chooses Deny
- **THEN** the result page says the request was denied, and `bank`'s next poll gets `access_denied`

#### Scenario: Answer refused
- **GIVEN** a pending request for `alice`
- **WHEN** `bob`'s session opens its review page or posts Allow for it, `alice` posts Allow without the CSRF token, or a browser without a session posts Allow
- **THEN** the responses are 404, 404, 403 and 401, and the client still gets `authorization_pending`

### Requirement: Step-up and consent come before approval
Reviewing a request SHALL first add a second factor to the session when the client or the user requires MFA or the request asked for `acr_values=mfa`, with enrollment and step-up as in the browser flow; cancelling that step MUST deny the request. When the client asks for consent not yet given for the scopes, the review page MUST list them and Allow MUST store the consent; if it cannot be saved, the request stays pending.

#### Scenario: Second factor before review
- **GIVEN** a request from `bank` for `alice` with `acr_values=mfa`, and `alice` with TOTP enrolled and a password-only session
- **WHEN** she opens the request's review page
- **THEN** the browser is sent to the second-factor step first, and the tokens issued after Allow have `amr` containing `otp` and `acr` `mfa`

#### Scenario: Step-up cancelled
- **GIVEN** `alice` sent to the second-factor step for a request from `bank`
- **WHEN** she cancels the sign-in
- **THEN** `bank`'s next poll gets `access_denied`

#### Scenario: Consent on the review page
- **GIVEN** client `bank` set to ask for consent, `alice` with no consent stored, and a request with `scope=openid email`
- **WHEN** she reviews it and chooses Allow
- **THEN** the review page listed "Sign you in" and "Your email address", and `alice` has a stored consent for `bank` covering `openid` and `email`

### Requirement: The review page offers a choice per scope
When the review page asks for consent, it SHALL offer the same choice per scope as the consent page. Allow MUST store the consent for the granted scopes only, and the tokens SHALL carry the granted scope; `openid`, which every request has, is always granted.

#### Scenario: Review with some scopes
- **GIVEN** client `bank` set to ask for consent and a request with `scope=openid email offline_access`
- **WHEN** `alice` unchecks `email` on the review page and chooses Allow, and `bank` polls
- **THEN** the token response's `scope` is `openid offline_access`, and the stored consent covers `openid` and `offline_access` only

### Requirement: The client polls the token endpoint
With CIBA on, the token endpoint SHALL accept `grant_type=urn:openid:params:grant-type:ciba` with `auth_req_id` from the client that made the request, in poll and ping mode, and answer 400 `authorization_pending` until the user answers and, once, the token response after Allow (ID and access tokens, a refresh token when `offline_access` is granted, the client's fault applied). An unknown or redeemed `auth_req_id`, or another client's, MUST get 400 `invalid_grant`.

#### Scenario: Pending then tokens (CIBA)
- **GIVEN** a request from `bank` for `alice` with `scope=openid profile offline_access`
- **WHEN** `bank` polls before she answers, and again after the interval once she has chosen Allow
- **THEN** the first response is 400 `authorization_pending`, and the second is 200 with an ID token for `alice` with `aud` `bank` and no `nonce`, an access token userinfo accepts, and a refresh token the token endpoint accepts

#### Scenario: Request redeemed twice or by another client
- **GIVEN** a request from `bank` that was approved and redeemed, and another approved request from `bank`
- **WHEN** `bank` polls with the first again, and client `other` polls with the second
- **THEN** both responses are 400 `invalid_grant`, and `bank` can still redeem the second

#### Scenario: Token fault applies to CIBA
- **GIVEN** client `bank` with the fault `expired` and an approved request
- **WHEN** `bank` polls
- **THEN** the response is 200 and the ID token's `exp` is in the past


#### Scenario: CIBA without offline_access
- **GIVEN** a request from `bank` for `alice` with `scope=openid profile`
- **WHEN** she chooses Allow and `bank` polls after the interval
- **THEN** the response is 200 with an ID token and an access token, and has no `refresh_token`

### Requirement: CIBA tokens can be DPoP-bound
At the CIBA grant, a valid DPoP proof SHALL bind the access token as it does for the other grants (`cnf.jkt`, `token_type` `DPoP`), and a client that requires DPoP MUST send one.

#### Scenario: DPoP-bound CIBA tokens
- **GIVEN** an approved request from `bank`, and a DPoP proof key whose RFC 7638 thumbprint is `T`
- **WHEN** `bank` polls with a valid proof for that key
- **THEN** the response is 200 with `token_type` `DPoP` and an access token with `cnf.jkt` `T`

### Requirement: Polling errors tell the client what to do
A poll sooner than the interval after the previous poll MUST get 400 `slow_down` and add 5 seconds to that request's interval. A poll after Deny MUST get 400 `access_denied`, and one after the request's expiry 400 `expired_token`.

#### Scenario: CIBA polling too fast
- **GIVEN** a request with interval 5 seconds, polled once
- **WHEN** the client polls again 1 second later, and then 6 seconds after that
- **THEN** both responses are 400 `slow_down`, since the interval is now 10 seconds

#### Scenario: CIBA request expired
- **GIVEN** a request made with `requested_expiry=2` that nobody answered
- **WHEN** the client polls after 3 seconds
- **THEN** the response is 400 `expired_token`, and the request is no longer in `alice`'s list

### Requirement: Ping clients are notified
When a user allows or denies a request of a ping client, the system SHALL POST `{"auth_req_id": "<id>"}` as JSON to the client's notification endpoint with the request's `client_notification_token` as bearer token, once, without following redirects, within the back-channel timeout. A failed notification SHALL be logged, not retried, and MUST NOT change the request. Poll clients and expired requests MUST NOT be notified.

#### Scenario: Ping after Allow
- **GIVEN** ping client `pingbank` with a notification endpoint, and a request made with `client_notification_token=t0k3n`
- **WHEN** `alice` allows it
- **THEN** the endpoint receives one POST with `Authorization: Bearer t0k3n` and the request's `auth_req_id`, and `pingbank`'s next poll gets the tokens

#### Scenario: Ping after Deny
- **GIVEN** a request of ping client `pingbank`
- **WHEN** `alice` denies it
- **THEN** the endpoint receives one POST with the `auth_req_id`, and the next poll gets `access_denied`

#### Scenario: Notification not delivered
- **GIVEN** ping client `pingbank` whose endpoint answers 500, or redirects, or does not answer within the timeout
- **WHEN** `alice` allows a request
- **THEN** her result page still says the app is signed in, the endpoint gets exactly one request, and the next poll gets the tokens

#### Scenario: Poll clients not notified
- **GIVEN** poll client `bank` with a notification endpoint configured from an earlier ping setting
- **WHEN** `alice` allows a request of `bank`
- **THEN** that endpoint receives nothing

### Requirement: Pings can be broken on purpose
The client fault `ciba_ping_wrong_token` SHALL send the notification with another bearer token, and `ciba_ping_missing` SHALL send none; neither changes the tokens. Token faults MUST NOT change the notification.

#### Scenario: Broken pings
- **GIVEN** ping client `pingbank` with the fault `ciba_ping_wrong_token`, and another with `ciba_ping_missing`
- **WHEN** `alice` allows a request of each
- **THEN** the first endpoint receives a bearer token other than the request's `client_notification_token`, the second receives nothing, and both clients get valid tokens when they poll

#### Scenario: Token faults leave pings alone
- **GIVEN** ping client `pingbank` with the fault `expired`
- **WHEN** `alice` allows a request made with `client_notification_token=t0k3n`
- **THEN** the endpoint receives one POST with `Authorization: Bearer t0k3n`, and the polled ID token's `exp` is in the past

### Requirement: The test API lists CIBA requests
With CIBA on and the test API key, `GET /test/ciba?username=<name>` SHALL list that user's pending requests as JSON with `auth_req_id`, `client_id`, `scope`, `binding_message` and `expires_at`. An unknown user MUST get 404 and a missing or wrong key 401; with CIBA off the route MUST answer 404.

#### Scenario: CI lists requests
- **GIVEN** the test API and CIBA on, and a request from `bank` for `alice` with binding message "Order 4711"
- **WHEN** the test lists `alice`'s requests
- **THEN** the answer is 200 with one entry holding the request's `auth_req_id`, `bank` and "Order 4711"

#### Scenario: List refused
- **GIVEN** the test API on
- **WHEN** the test lists an unknown user's requests, lists without the key, or lists while CIBA is off
- **THEN** the answers are 404, 401 and 404

### Requirement: The test API answers CIBA requests
With CIBA on and the test API key, `POST /test/ciba/approve` and `POST /test/ciba/deny` with a JSON `auth_req_id` SHALL answer 204 and answer the request as the account page does, pings included, without consent or session. Approval SHALL take optional `amr` (default `pwd`, or `pwd` and `otp` when a second factor is needed) and MUST answer 400 `invalid_request` when it does not meet that need. An unknown, expired or answered request MUST answer 404.

#### Scenario: CI approves a request
- **GIVEN** the test API and CIBA on, and a request from `bank` for `alice`
- **WHEN** the test approves the request's `auth_req_id`
- **THEN** the answer is 204, and `bank`'s next poll gets tokens with `amr` `["pwd"]` and no `sid`

#### Scenario: CI denies a request
- **GIVEN** the test API and CIBA on, and a request from `bank` for `alice`
- **WHEN** the test denies it
- **THEN** the answer is 204 and `bank`'s next poll gets `access_denied`

#### Scenario: Test API refuses
- **GIVEN** the test API and CIBA on, and a request with `acr_values=mfa`
- **WHEN** the test approves it with `amr` `["pwd"]`, approves an unknown `auth_req_id`, approves an answered one, or calls without the key
- **THEN** the answers are 400 `invalid_request`, 404, 404 and 401, and the request is still pending

### Requirement: Discovery advertises CIBA
With CIBA on, root discovery without a profile, and the discovery of a profile whose provider has CIBA (Okta, Auth0), SHALL list `backchannel_authentication_endpoint` `{issuer}/bc-authorize`, `backchannel_token_delivery_modes_supported` `["poll","ping"]`, `backchannel_user_code_parameter_supported` `true`, `backchannel_authentication_request_signing_alg_values_supported` (the client JWT algorithms) and the CIBA grant type. Other profile discovery MUST NOT. There SHALL be no tenant alias.

#### Scenario: Discovery lists CIBA
- **GIVEN** CIBA on and Entra tenant ID `T`
- **WHEN** a client reads `/.well-known/openid-configuration` and `/T/v2.0/.well-known/openid-configuration`
- **THEN** the root document lists the endpoint `{issuer}/bc-authorize`, the two modes, `backchannel_user_code_parameter_supported` `true`, the signing algorithms and the CIBA grant type, the tenant document lists none of them, and a POST to `/T/bc-authorize` is 404

#### Scenario: Provider with CIBA
- **GIVEN** CIBA on and the Auth0 profile
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** it lists `backchannel_authentication_endpoint` `{issuer}/bc-authorize` and the CIBA grant type

### Requirement: Reset and expiry drop CIBA requests
`POST /test/reset` SHALL drop every CIBA request, pending or answered; an `auth_req_id` from before the reset MUST get `invalid_grant`. If the reset cannot be saved, the requests MUST stay. Expired requests SHALL disappear from the account page and the test API list.

#### Scenario: Reset with a CIBA request
- **GIVEN** the test API and CIBA on, and an approved request
- **WHEN** the test API resets and the client polls
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Reset that cannot be saved keeps CIBA requests
- **GIVEN** an on-disk store that cannot be written and a pending request
- **WHEN** the test API resets
- **THEN** the response is 500 and the client still gets `authorization_pending`

### Requirement: Approved requests belong to the approving session
Tokens for a request allowed on the account page SHALL carry that session's `sid`, `auth_time` and `amr`, and the client SHALL count as used in that session, so ending the session sends the client a back-channel logout token when it has a back-channel logout URI. Requests approved through the test API have no session and MUST NOT be tied to any.

#### Scenario: Logout notifies the CIBA client
- **GIVEN** `bank` with a back-channel logout URI, and `alice` who allowed a request of `bank` in her browser session, and `bank` redeemed it
- **WHEN** `alice` signs out at the identity provider
- **THEN** `bank`'s back-channel logout URI receives a logout token whose `sid` equals the ID token's `sid`

#### Scenario: Test API approval has no session
- **GIVEN** `bank` with a back-channel logout URI, a request of `bank` approved through the test API, and `alice` signed in in a browser
- **WHEN** `alice` signs out
- **THEN** `bank`'s back-channel logout URI receives nothing

### Requirement: Users have a CIBA user code
A user MAY have a CIBA user code, a secret known only to the user, set as `ciba_user_code` in the configuration (at least 4 characters), in the admin user form, where it can also be removed, and through the test API's users. It SHALL be stored hashed and never shown.

#### Scenario: User code in the configuration and the admin form
- **GIVEN** user `alice` configured with `ciba_user_code` `4711` and `bob` with none
- **WHEN** an administrator opens both users' pages, sets `bob`'s code to `2468`, and removes `alice`'s
- **THEN** the pages show that `alice` has a code and `bob` none without showing it, and afterwards `bob`'s code is `2468` and `alice` has none

#### Scenario: Too short a user code
- **WHEN** a user is configured with `ciba_user_code` `123`, or the admin form sets it
- **THEN** loading fails naming `ciba_user_code`, and the form answers 400 and saves nothing

### Requirement: Clients with user codes send them
A request from a client with `backchannel_user_code_parameter` MUST carry `user_code` (else 400 `missing_user_code`), and it MUST be the named user's CIBA user code (else 400 `invalid_user_code`, also for a user without one). No request is created then.

#### Scenario: User code checked
- **GIVEN** CIBA on, client `bank` with `backchannel_user_code_parameter`, `alice` with CIBA user code `4711` and `bob` with none
- **WHEN** `bank` sends valid requests for `alice` without `user_code`, with `user_code=1234` and with `user_code=4711`, and one for `bob` with `user_code=4711`
- **THEN** the answers are 400 `missing_user_code`, 400 `invalid_user_code`, 200, and 400 `invalid_user_code`, and `alice` has one sign-in request

### Requirement: Signed authentication requests
A request MAY carry its parameters in `request`, a JWT signed with the client's keys under the client JWT rules, with `aud` the issuer, `iss` the client ID, `exp`, `iat`, `nbf` and `jti`; its claims are then the request's parameters, and other parameters but client authentication are ignored. A client with `backchannel_authentication_request_signing_alg` MUST send it signed with that algorithm. Anything else MUST get 400 `invalid_request`, creating nothing.

#### Scenario: Signed request accepted
- **GIVEN** CIBA on and client `bank` with an RSA key
- **WHEN** `bank` posts `request`, signed with its key, holding `login_hint` `alice`, `scope` `openid` and `binding_message` `Order 4711` with the required claims, and a `login_hint` `bob` outside it
- **THEN** the response is 200, and `alice`'s sign-in requests list one from `bank` showing "Order 4711"

#### Scenario: Invalid signed requests
- **GIVEN** CIBA on and client `bank` with an RSA key
- **WHEN** `bank` posts requests signed with another key, without `jti`, without `nbf`, with an `exp` in the past, with `aud` another issuer, and with `iss` another client
- **THEN** each answer is 400 `invalid_request` and no request is created

#### Scenario: Signing required
- **GIVEN** CIBA on and client `bank` with an RSA and a P-256 key and `backchannel_authentication_request_signing_alg` `RS256`
- **WHEN** `bank` posts a valid unsigned request, one signed with ES256, and one signed with RS256
- **THEN** the answers are 400 `invalid_request` twice and then 200
