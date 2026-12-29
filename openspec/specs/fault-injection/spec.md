# fault-injection Specification

## Purpose
Deliberately broken responses, set per client or service provider, so apps can be tested for refusing bad tokens and assertions.

## Requirements

### Requirement: OIDC faults per client
When a client has a fault set, the system SHALL still complete the flow and issue tokens, broken in exactly the chosen way: `expired` (lifetime already over, negative `expires_in`), `wrong_audience` (`aud` is not the client, `azp` is), `wrong_issuer` (`iss` is not the issuer), `bad_signature` (signature does not verify), `missing_nonce` (no `nonce`), `wrong_nonce` (a different `nonce`). Everything else about the tokens MUST stay correct, and an unknown fault name MUST change nothing.

#### Scenario: No fault
- **WHEN** tokens are issued to a client without a fault
- **THEN** the ID token verifies and has the right issuer, audience, nonce and lifetime

#### Scenario: Expired tokens
- **GIVEN** a client with the `expired` fault
- **WHEN** tokens are issued
- **THEN** the ID and access tokens are validly signed and already expired, and `expires_in` is negative

#### Scenario: Wrong audience or issuer
- **WHEN** tokens are issued under `wrong_audience` or `wrong_issuer`
- **THEN** only `aud`, or only `iss`, differs from the correct value, and the signature verifies

#### Scenario: Invalid signature
- **WHEN** tokens are issued under `bad_signature`
- **THEN** neither the ID token nor the access token verifies with the published key

#### Scenario: Nonce faults
- **WHEN** tokens are issued under `missing_nonce` or `wrong_nonce`
- **THEN** the ID token has no `nonce`, or one that differs from the request's

#### Scenario: Unknown fault name
- **WHEN** a client's fault is a name the system does not know
- **THEN** the tokens are correct

### Requirement: The identity provider rejects its own faulty access tokens
An access token issued under `expired`, `wrong_issuer` or `bad_signature` MUST be refused by the userinfo endpoint like any other invalid token.

#### Scenario: Faulty access token at userinfo
- **WHEN** such a token is presented at `/userinfo`
- **THEN** the response is 401 `invalid_token`

### Requirement: SAML faults per service provider
When a service provider has a fault set, the system SHALL still deliver a Response, broken in exactly the chosen way: `expired` (validity window in the past), `wrong_audience`, `wrong_issuer`, `bad_signature` (content changed after signing, so the signature fails), `unsigned` (no signature on the Response or the assertion). Faults other than `bad_signature` and `unsigned` MUST leave the signatures valid.

#### Scenario: Expired assertion
- **WHEN** a Response is issued under `expired`
- **THEN** its conditions and subject confirmation ended in the past, and its signature verifies

#### Scenario: Wrong audience or issuer
- **WHEN** a Response is issued under `wrong_audience` or `wrong_issuer`
- **THEN** the audience, or the issuer of the Response and the assertion, is not the correct value, and the signature verifies

#### Scenario: Invalid signature
- **WHEN** a Response is issued under `bad_signature`, with or without "sign response"
- **THEN** a signature is present and does not verify

#### Scenario: Unsigned
- **WHEN** a Response is issued under `unsigned`, even with "sign response" on
- **THEN** neither the Response nor the assertion carries a signature

#### Scenario: Faults in the response builder
- **WHEN** the response builder is called with each fault
- **THEN** only the property named by the fault deviates from a correct Response

### Requirement: Outages apply to the endpoints of their roles
The system SHALL support outages. An outage names one or more endpoint roles: `discovery`, `jwks`, `token`, `userinfo`, `introspect`, `revoke`, `par`, `device_authorization` or `saml_metadata`. A role SHALL cover IdPify's root path for that endpoint and every path of the active emulation profile that serves the same endpoint. Outages MUST NOT apply to any other path, including the sign-in, consent, authorization, SAML SSO and logout, account, admin and test API paths.

#### Scenario: Profile path shares the role
- **GIVEN** the Entra profile and an outage on `token` with mode `status` and status 500
- **WHEN** a client posts to the tenant token path `/{tenant}/oauth2/v2.0/token`
- **THEN** the response is 500 with `{"error":"server_error"}`

#### Scenario: SAML metadata unavailable
- **GIVEN** an outage on `saml_metadata` with mode `status` and status 502
- **WHEN** the SAML metadata is fetched
- **THEN** the response is 502

#### Scenario: Other paths are not affected
- **GIVEN** outages with mode `status` on every role
- **WHEN** the sign-in page, `/authorize`, the admin pages and the test API are requested
- **THEN** each answers as without outages

### Requirement: Error answers
An outage with mode `status` SHALL answer a request of its roles with the HTTP status given (500, 502, 503 or 504), with a `Retry-After` header when `retry_after` is set, and a JSON body `{"error": "temporarily_unavailable"}` for 503 or `{"error": "server_error"}` otherwise. The request MUST NOT be handled.

#### Scenario: Token endpoint answers 503 in the middle of a sign-in
- **GIVEN** a browser that has signed in and holds an authorization code for client `web`, and an outage on `token` with mode `status`, status 503 and `retry_after` 30
- **WHEN** the client redeems the code
- **THEN** the response is 503 with `Retry-After: 30` and `{"error":"temporarily_unavailable"}`, and once the outage is removed the same code is redeemed successfully

### Requirement: Slow answers
An outage with mode `delay` SHALL send the normal answer `delay_ms` milliseconds after the request arrived, unless the client closes the connection first.

#### Scenario: Slow discovery
- **GIVEN** an outage on `discovery` with mode `delay` and `delay_ms` 300
- **WHEN** the discovery document is fetched
- **THEN** it arrives no sooner than 300 ms after the request, complete and with status 200

### Requirement: Lost connections
An outage with mode `drop` SHALL close the connection with no response. An outage with mode `hang` SHALL send nothing until the client closes the connection, the server stops, or 5 minutes pass, and then close the connection with no response. In both modes the request MUST NOT be handled, and other requests MUST still be answered.

#### Scenario: Key set connection dropped
- **GIVEN** an outage on `jwks` with mode `drop`
- **WHEN** the key set is fetched
- **THEN** the client gets a connection error and no HTTP response, and the server keeps answering other requests

#### Scenario: Hanging userinfo
- **GIVEN** an outage on `userinfo` with mode `hang`
- **WHEN** a client calls userinfo with a valid access token and a 200 ms timeout
- **THEN** the client times out without a response, and the server answers other requests meanwhile

### Requirement: Truncated answers
An outage with mode `garbage` SHALL let the request be handled normally and send the answer's status and headers with only the first half of its body.

#### Scenario: Truncated token answer
- **GIVEN** an outage on `token` with mode `garbage`
- **WHEN** a client redeems a valid authorization code
- **THEN** the response is 200 with `Content-Type: application/json` and a body that is not valid JSON, and the code has been used

### Requirement: Which outage applies
An outage with a `client_id` SHALL apply only to requests that name that client; one without applies to every request of its roles. When several active outages match a request, one with a `client_id` SHALL win, and otherwise the one added first. An outage with a `count` SHALL end after affecting that many requests. Each affected request SHALL be logged with the outage's ID, the role and the mode.

#### Scenario: Outage limited to one client
- **GIVEN** an outage on `token` with mode `status`, status 503 and `client_id` `web`
- **WHEN** client `web` and client `other` each redeem a valid code (with the client ID in the form, or in Basic authentication)
- **THEN** `web` gets 503 and `other` gets its tokens

#### Scenario: Client outage wins over a general one
- **GIVEN** an outage on `token` with mode `status` and status 500, added before an outage on `token` with mode `status`, status 503 and `client_id` `web`
- **WHEN** client `web` redeems a code
- **THEN** the response is 503

#### Scenario: Outage ends after its count
- **GIVEN** an outage on `discovery` with mode `status`, status 500 and `count` 2
- **WHEN** discovery is fetched three times
- **THEN** the first two responses are 500, the third is 200, and the outage is no longer listed

### Requirement: Outages through the test API
With `test_mode.api_key` set, the test API SHALL add an outage with `POST /test/outages` (201, the outage with its `id` and remaining count), list the active ones with `GET /test/outages` (200), and remove one with `DELETE /test/outages/{id}` (204, or 404 for an unknown ID) or all with `DELETE /test/outages` (204). Without a configured key these MUST answer 404, and without the right key 401.

#### Scenario: Add, list and remove an outage
- **GIVEN** the test API on
- **WHEN** an outage on `token` with mode `status` and status 503 is posted, the outages are listed, and the outage is deleted by its ID
- **THEN** the post answers 201 with an `id`, the list contains it, the delete answers 204, the list is then empty, and the token endpoint answers normally

#### Scenario: Remove all outages
- **GIVEN** two active outages
- **WHEN** `DELETE /test/outages` is called
- **THEN** the response is 204 and no outage is listed

#### Scenario: Unknown outage ID
- **WHEN** `DELETE /test/outages/nosuch` is called with the key
- **THEN** the response is 404

#### Scenario: Outage API needs the key
- **GIVEN** the test API on
- **WHEN** an outage is posted without the key
- **THEN** the response is 401 and no outage is listed

### Requirement: Outage settings are checked
Wherever an outage is set, it MUST be refused, naming the problem and adding nothing, when it has an unknown member, an unknown role or mode, no role, a `status` other than 500, 502, 503 or 504, for `delay` a `delay_ms` missing, below 1 or above 120000, a member its mode does not use, a negative `retry_after`, a `count` below 1, or a `client_id` of no client. The test API MUST answer such a body with 400.

#### Scenario: Invalid outage refused
- **GIVEN** the test API on
- **WHEN** outages are posted with the role `authorize`, with mode `status` and status 404, with mode `delay` and no `delay_ms`, with `delay_ms` 120001, with `count` 0, with `client_id` `nosuch`, and with an unknown member
- **THEN** each response is 400 naming the problem, and no outage is listed

### Requirement: Outages through the admin UI
An admin SHALL be able to list the active outages, add one, end one and end all on an admin page, with the same choices and checks as the test API; the page MUST be available whether or not the test API is on. Every change MUST require the admin's CSRF token. A refused form MUST show the problem and add nothing. While any outage is active, the admin dashboard SHALL show how many.

#### Scenario: Admin adds and ends an outage
- **GIVEN** a signed-in admin
- **WHEN** the admin adds an outage on `discovery` with mode `status` and status 503, then ends it
- **THEN** discovery answers 503 while it is listed, the dashboard shows 1 active outage, and discovery answers 200 after it is ended

#### Scenario: Admin form without CSRF token
- **GIVEN** a signed-in admin
- **WHEN** the add form is posted without the CSRF token
- **THEN** the response is 403 and no outage is listed

#### Scenario: Admin form with invalid values
- **GIVEN** a signed-in admin
- **WHEN** the add form is posted with mode `delay` and `delay_ms` 0
- **THEN** the page shows the problem and no outage is listed

#### Scenario: Outages page needs an admin
- **GIVEN** a signed-in user who is not an admin
- **WHEN** the user opens the outages page
- **THEN** the response is 403

### Requirement: Configured outages
The configuration file MAY list outages under a top-level `outages` array, with the same members and rules as the test API (except `id`). They SHALL be active from start, and `/test/reset` SHALL make the active outages exactly the configured ones again, with their full counts. A configured outage breaking a rule MUST stop startup with a message naming the outage's position and the problem.

#### Scenario: Outage from the configuration file
- **GIVEN** a configuration with an outage on `jwks` with mode `status` and status 503
- **WHEN** the server starts and the key set is fetched
- **THEN** the response is 503 and the outage is listed by the test API

#### Scenario: Reset restores the configured outages
- **GIVEN** a configured outage with `count` 1 that has been used up, and an outage added through the test API
- **WHEN** the test API resets
- **THEN** the configured outage is listed again with a remaining count of 1, and the added one is gone

#### Scenario: Invalid configured outage
- **WHEN** the configuration has an outage with mode `hang` and a `status`
- **THEN** loading fails naming `outages[0]` and `status`

### Requirement: Rate limits count requests per client
A rate limit names outage roles, a `limit` and a clock-aligned `window` (a `1m` window starts on the minute), and optionally a `client_id`. Within a window the system SHALL count its roles' requests per client the request names, as outages identify it (requests naming none share a count); with a `client_id`, only that client's. Rate limits MUST NOT apply to paths outages do not apply to.

#### Scenario: Counted per client
- **GIVEN** a rate limit on `token` of 1 request per `1m`
- **WHEN** clients `web` and `other` each make one request, then `web` another
- **THEN** both first requests get tokens and `web`'s second gets 429

#### Scenario: A limit for one client
- **GIVEN** a rate limit on `token` of 1 request per `1m` with `client_id` `web`
- **WHEN** `web` and `other` each make two requests
- **THEN** `web`'s second gets 429 and both of `other`'s get tokens

#### Scenario: Several roles and limits
- **GIVEN** a rate limit on `discovery` and `jwks` of 3 per `1m`, and another on `jwks` of 1 per `1m`
- **WHEN** the key set is fetched twice and discovery once
- **THEN** the second key set fetch gets 429 and discovery is answered

### Requirement: Requests over a limit are refused
A request that would exceed any matching limit SHALL be answered 429 with `Retry-After`, the whole seconds until that window ends (at least 1), and `{"error":"temporarily_unavailable","error_description":…}` naming the limit. It MUST NOT be handled or counted.

#### Scenario: The limit is reached and the window ends
- **GIVEN** a rate limit on `token` of 2 requests per `1m`
- **WHEN** client `web` makes three client-credentials requests within one minute, and another after the window ends
- **THEN** the first two get tokens, the third gets 429 with `Retry-After` the seconds left in the minute and `{"error":"temporarily_unavailable"}`, and the fourth gets tokens

### Requirement: Okta's rate limit answers
Under the Okta profile, the 429 body SHALL be Okta's `E0000047` error (`errorCode`, `errorSummary` "API call exceeded rate limit due to too many requests.", `errorLink`, `errorId`, `errorCauses`), and every answer of an endpoint under a matching limit SHALL carry `X-Rate-Limit-Limit`, `X-Rate-Limit-Remaining` and `X-Rate-Limit-Reset` (the window's end in epoch seconds), for the limit with the fewest requests left.

#### Scenario: Okta's form
- **GIVEN** the Okta profile and a rate limit on `token` of 1 per `1m`
- **WHEN** a client makes two token requests at the authorization server's token path
- **THEN** the first answer has `X-Rate-Limit-Limit: 1` and `X-Rate-Limit-Remaining: 0`, and the second is 429 with `errorCode` `E0000047` and `X-Rate-Limit-Reset` the end of the minute

### Requirement: Auth0's rate limit headers
Under the Auth0 profile every answer of an endpoint under a matching limit SHALL carry `x-ratelimit-limit`, `x-ratelimit-remaining` and `x-ratelimit-reset`, as Okta's headers. Without the Okta or Auth0 profile no such headers are sent.

#### Scenario: Auth0's headers
- **GIVEN** the Auth0 profile and a rate limit on `token` of 2 per `1m`
- **WHEN** a client makes a token request at `/oauth/token`
- **THEN** the answer has `x-ratelimit-limit: 2`, `x-ratelimit-remaining: 1` and `x-ratelimit-reset` the end of the minute

#### Scenario: No headers without those profiles
- **GIVEN** no profile and a rate limit on `token` of 2 per `1m`
- **WHEN** a client makes a token request
- **THEN** the answer has no rate limit headers

### Requirement: Rate limits through the test API and the admin UI
With `test_mode.api_key` set, the test API SHALL add a rate limit with `POST /test/rate-limits` (201, the limit with its `id`), list them with `GET /test/rate-limits` (200), and remove one with `DELETE /test/rate-limits/{id}` (204, or 404) or all with `DELETE /test/rate-limits` (204); without a key these MUST answer 404, and without the right key 401. An admin SHALL be able to list, add, remove one and remove all on an admin page, with the same checks, every change requiring the CSRF token.

#### Scenario: Add, list and remove through the API
- **GIVEN** the test API on
- **WHEN** a rate limit on `token` of 1 per `1m` is posted, listed, used up, and deleted by its ID
- **THEN** the post answers 201 with an `id`, the list holds it, the second token request gets 429, the delete answers 204, and the next token request gets tokens

#### Scenario: Admin adds and removes a rate limit
- **GIVEN** a signed-in admin
- **WHEN** the admin adds a rate limit on `discovery` of 1 per `1m`, fetches discovery twice, then removes the limit
- **THEN** the second fetch gets 429 while the limit is listed, and discovery answers 200 after it is removed

#### Scenario: Admin form without CSRF token
- **GIVEN** a signed-in admin
- **WHEN** the add form is posted without the CSRF token
- **THEN** the response is 403 and no rate limit is listed

### Requirement: Rate limit settings are checked
Wherever a rate limit is set, it MUST be refused, naming the problem and adding nothing, when it has an unknown member, an unknown or repeated role, no role, a `limit` below 1 or above 1000000, a `window` missing, under 1 second or over 24 hours, or a `client_id` of no client. The test API MUST answer such a body with 400, and the admin form MUST show the problem.

#### Scenario: Invalid rate limits refused
- **GIVEN** the test API on
- **WHEN** rate limits are posted with the role `authorize`, with `limit` 0, with no `window`, with `window` `500ms`, with `window` `25h`, with `client_id` `nosuch`, and with an unknown member
- **THEN** each response is 400 naming the problem, and no rate limit is listed

### Requirement: Configured rate limits
The configuration file MAY list rate limits under a top-level `rate_limits` array, with the same members and rules. They SHALL be in effect from start, and `/test/reset` SHALL make the rate limits exactly the configured ones again, with no requests counted. A configured rate limit breaking a rule MUST stop startup naming its position and the problem.

#### Scenario: Rate limit from the configuration file, and reset
- **GIVEN** a configuration with a rate limit on `jwks` of 1 per `1m`, the key set fetched twice, and a rate limit added through the test API
- **WHEN** the test API resets and the key set is fetched again
- **THEN** the second fetch before the reset got 429, the fetch after the reset is answered, and only the configured limit is listed

#### Scenario: Invalid configured rate limit
- **WHEN** the configuration has a rate limit with `window` `0s`
- **THEN** loading fails naming `rate_limits[0]` and `window`

### Requirement: JARM responses can be broken on purpose
A client with fault `jarm_expired`, `jarm_wrong_audience`, `jarm_wrong_issuer`, `jarm_bad_signature` or `jarm_alg_none` SHALL receive, for a JARM response mode, a `response` JWT that is already expired, addressed to another audience, from another issuer, with a signature that does not verify, or unsigned (`alg` `none`, empty signature). The response parameters and the tokens MUST stay correct, and responses without a JARM mode MUST not change.

#### Scenario: Broken signed responses
- **GIVEN** client `web` with each of the five JARM faults in turn
- **WHEN** a signed-in browser sends a request with `response_mode=query.jwt`
- **THEN** the `response` JWT has an `exp` in the past, an `aud` other than `web`, an `iss` other than the issuer, a signature that does not verify with the published key, or `alg` `none` and an empty third part, its `code` can still be redeemed, and the tokens are correct

#### Scenario: Other response modes unchanged
- **GIVEN** client `web` with the fault `jarm_bad_signature`
- **WHEN** a signed-in browser sends a request without `response_mode`
- **THEN** the redirect carries a plain `code`, and the tokens verify

#### Scenario: JARM fault names checked
- **WHEN** the configuration sets a client's fault to `jarm_unsigned`
- **THEN** loading fails naming the fault and the accepted values

### Requirement: Encryption and signed userinfo can be broken on purpose
A client SHALL be able to receive, on purpose, an ID token that is not encrypted although it asked for encryption (`id_token_unencrypted`), one encrypted to a key that is not its own (`id_token_wrong_key`), a userinfo answer that is plain JSON although it asked for a JWT (`userinfo_unsigned`), or a userinfo JWT whose signature does not verify (`userinfo_bad_signature`). Everything else MUST stay correct.

#### Scenario: Broken encryption
- **GIVEN** client `web` with ID token encryption set, and the fault `id_token_unencrypted`, then `id_token_wrong_key`
- **WHEN** it redeems a code
- **THEN** the first ID token is a plain signed JWT that verifies, and the second is a JWE with `web`'s `kid` that its private key cannot decrypt

#### Scenario: Broken signed userinfo
- **GIVEN** client `web` with `userinfo_signed_response_alg` `RS256`, and the fault `userinfo_unsigned`, then `userinfo_bad_signature`
- **WHEN** userinfo receives its access token
- **THEN** the first answer is JSON with the right claims, and the second a JWT whose signature does not verify with the published key

### Requirement: The authorization response's issuer can be broken on purpose
A client with fault `authz_no_iss` SHALL receive authorization responses without `iss` (RFC 9207), and with `authz_wrong_iss` an `iss` that is not the issuer, for successful and error responses in the query, fragment and form post modes. Codes and tokens MUST stay correct, JARM responses MUST NOT change, the faults MUST be accepted for every client, FAPI clients included, and unknown fault names MUST be refused.

#### Scenario: Missing issuer
- **GIVEN** client `web` with the fault `authz_no_iss`
- **WHEN** a signed-in browser completes an authorization request
- **THEN** the redirect carries a `code` and no `iss`, and the code can be redeemed for correct tokens

#### Scenario: Wrong issuer
- **GIVEN** client `web` with the fault `authz_wrong_iss`
- **WHEN** a signed-in browser completes an authorization request, and another request is refused with `invalid_scope`
- **THEN** both redirects carry an `iss` that differs from the issuer, and the first one's code can be redeemed for correct tokens

#### Scenario: Form post carries the fault
- **GIVEN** client `web` with the fault `authz_no_iss`
- **WHEN** a signed-in browser completes a request with `response_mode=form_post`
- **THEN** the posted form has `code` and `state` and no `iss`

#### Scenario: JARM responses unchanged
- **GIVEN** client `web` with the fault `authz_wrong_iss`
- **WHEN** a signed-in browser completes a request with `response_mode=jwt`
- **THEN** the `response` JWT's `iss` is the issuer, and it verifies

#### Scenario: Issuer fault names checked
- **WHEN** the configuration sets a client's fault to `authz_missing_iss`
- **THEN** loading fails naming the fault and the accepted values
