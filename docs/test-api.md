# Test API

The test-mode password grant and the test API, which skip the sign-in pages in automated tests.

**The password grant and the test API skip the sign-in pages. Turn them on only in test environments.** Both are off unless the configuration turns them on.

**Password grant.** With `test_mode.password_grant: true` the token endpoint accepts the resource owner password credentials grant, which most OAuth libraries support. MSAL's `acquire_token_by_username_password` works too with the [Entra profile](profiles.md#replacing-entra-id), with IdPify on port 443 (see [HTTPS in CI](ci.md#https-in-ci)).

```sh
curl -s -u app:app-secret -d grant_type=password -d username=alice -d password=alice-pass \
  -d scope="openid profile offline_access" http://localhost:8080/token
```

It follows the sign-in rules: a disabled user, and any sign-in that would ask for a second factor (the client or user requires MFA, or the user has one and the client's policy is not `none`), get `invalid_grant`, as in Entra ID. Use the test API for tokens with a second factor.

**Test API.** With `test_mode.api_key` set, every request sends `Authorization: Bearer <api_key>`; without the key setting the paths are 404, and a wrong key gets 401. The server logs a warning at start when the API is on.

| Endpoint | Does |
|---|---|
| `GET /test/openapi.json` | The test API's [OpenAPI description](#openapi-description), without the key. |
| `POST /test/reset` | Returns to the state of a fresh start: users, clients and service providers are exactly those in the configuration file, and every session, sign-in in progress, code, device code, refresh token, pending request, CIBA request, pushed authorization request, used DPoP proof and DPoP nonce is gone. The [outages](faults.md#outages) and [rate limits](faults.md#rate-limits) in effect are exactly those in the configuration file, with their full counts and nothing counted, and no account is [locked](faults.md#account-lockout), with the configuration's lockout settings. The signing key stays, so tokens already issued still verify. Users without a fixed `id` get a new one. Answers 204, or 500 with nothing changed if the store can't be saved. |
| `POST /test/keys/rotate` | Makes a new key the signing key and keeps the old one published as the previous key (see [Rotating the signing key](signing-keys.md#rotating-the-signing-key)). Answers 200 `{"current": "<kid>", "previous": "<kid>", "keys": {"RS256": {"current": "<kid>", "previous": "<kid>"}, ...}}` (`current` and `previous` are the RS256 key's; `keys` has every [enabled algorithm](signing-keys.md#signing-algorithms)); with [several previous keys](signing-keys.md#several-previous-keys) also `older`, the other previous key IDs newest first, at the top and per algorithm; with a [rotation schedule](signing-keys.md#scheduled-rotation) also `next_rotation` and, while a previous key is published, `previous_retires` (RFC 3339). Or 500 with nothing changed if the keys can't be saved. |
| `POST /test/keys/retire` | Stops publishing the previous keys of every algorithm that has any. Answers 200 with the same members as rotating, now without previous keys; when no algorithm has a previous key nothing changes. |
| `GET /test/ciba?username=<name>` | With [CIBA](oidc.md#ciba) on: the user's requests that wait for an answer, newest first, as a JSON array of `{"auth_req_id", "client_id", "scope", "binding_message", "expires_at"}`. Unknown user: 404. |
| `POST /test/ciba/approve` | With CIBA on: answers a request with Allow, as the user would on the account page, pings included, but without consent and without a session (no `sid`). JSON body: `auth_req_id` and optionally `amr` (default `["pwd"]`, or `["pwd", "otp"]` when the client, the user or `acr_values=mfa` needs a second factor). Answers 204; `amr` that does not meet that need, or bad JSON: 400 `invalid_request`; an unknown, expired or answered request: 404. |
| `POST /test/ciba/deny` | With CIBA on: answers a request with Deny. JSON body: `auth_req_id`. Answers 204, or 404 as for approve. |
| `PATCH /test/clients/{client_id}` | Changes the settings given of an OIDC client, so one pipeline can test an app against several faults, with and without consent, and so on. The JSON body has the configuration file's [client members](configuration.md), each optional (missing or `null` leaves the setting): `name`, `redirect_uris`, `post_logout_redirect_uris`, `mfa`, `fault`, `consent`, `required_scopes`, the logout URIs and their `_session_required`, `api_scopes`, `token_exchange`, `implicit_id_token`, `implicit_access_token`, `jwks` or `jwks_uri` (giving one replaces the other), `require_signed_request_object`, `require_pushed_authorization_requests`, `dpop_bound_access_tokens`, `dpop_nonce`, `fapi`, the two `_signed_response_alg`, `allowed_origins`, `allow_any_origin`, `empty_groups`, `claims_parameter` and the CIBA delivery settings. The client's type and credentials (`client_secret`, `public`, `token_endpoint_auth_method`) cannot be changed here. The settings are checked as on the admin form: a refused value or an unknown member is 400 naming the problem, and nothing changes. Answers 204; unknown client: 404. `/test/reset` restores the configured clients. |
| `GET /test/lockout` | The [lockout](faults.md#account-lockout) settings in force and the locked accounts: `{"lockout": {"attempts", "duration", "max_duration"} or null, "locked": [{"username", "locked_until", "seconds"}]}`, sorted by username (`locked_until` RFC 3339, `seconds` until it ends). |
| `PUT /test/lockout` | Sets the lockout settings, as the configuration's `lockout` block (`{"attempts": 3, "duration": "30s"}`, optionally `max_duration`), checked as there: 400 naming the problem, and nothing changes. Wrong-password counts and current locks stay. Answers 204. |
| `DELETE /test/lockout` | Turns lockout off: no account is counted or locked, and every count and lock is cleared. Answers 204. `/test/reset` and a restart restore the configuration's `lockout` block. |
| `POST /test/users/{username}/lock` | Locks the account as `attempts` wrong passwords would: the same length, longer each time with `max_duration`, and the same answers at the sign-in page and the token endpoint. On a locked account nothing changes (wrong passwords during a lockout are not counted either). The body is empty or `{}`. Answers 200 `{"username", "locked_until", "seconds"}`; lockout off: 409; unknown user: 404. |
| `POST /test/users/{username}/unlock` | Ends the user's [account lockout](faults.md#account-lockout) and sets the count of wrong passwords to zero, whether or not the account was locked. The body is empty or `{}`. Answers 204; unknown user: 404. |
| `POST /test/users/{username}/revoke-sessions` | Does what the administrator's **Revoke all sessions** does: ends every session of the user, each one notified like an administrator's revocation (a [logout token](oidc.md#back-channel-logout) to each client with a back-channel logout URI, a [SOAP LogoutRequest](saml.md#soap-single-logout) to each SAML provider with a SOAP logout URL; no front-channel logout), revokes every refresh token issued to the user for good under every profile, and removes the user's opaque access tokens. JWT access and ID tokens stay valid until they expire. The body is empty or `{}`. Answers 200 `{"id", "username", "sessions", "refresh_tokens", "access_tokens", "backchannel": {"confirmed": [], "unconfirmed": []}, "soap": {"confirmed": [], "unconfirmed": []}}`: the counts of what this call ended, and the client names and SAML entity IDs that confirmed or did not (arrays, never `null`). The configured admin is allowed. Unknown user: 404; a body with any member: 400. |
| `POST /test/users/import` | Creates [many users](#many-users) from a JSON list of users as in the configuration file (or an object whose `users` is one), or from CSV with `Content-Type: text/csv`; at most 10000 users and 8 MiB. All or none: answers 201 `{"created", "users": [{"id", "username"}], "provisioning": [{"target", "succeeded", "failed"}]}`, 400 naming the row (`users[1]`, `line 3`) and the problem, or 409 naming a username or ID that exists. |
| `POST /test/users/generate` | Creates numbered users: JSON body `count` (1 to 10000), `username` with `{n}`, and optionally `start` (0 or more, default 1), `password`, `email`, `name` (each may contain `{n}`), `groups`, `claims` (`{n}` in string values) and `mfa`. Answers as the import does. |
| `POST /test/outages` | Starts an [outage](faults.md#outages). JSON body: `endpoints` (a list of `discovery`, `jwks`, `token`, `userinfo`, `introspect`, `revoke`, `par`, `device_authorization`, `saml_metadata`), `mode` (`delay`, `status`, `drop`, `hang` or `garbage`), the mode's settings (`delay_ms`; `status` and optionally `retry_after`), and optionally `client_id` and `count`. Answers 201 with the outage, its `id` and `remaining` (-1 for no limit). A setting the mode does not use, an unknown member or value, or a `client_id` of no client: 400 naming the problem, and nothing starts. |
| `GET /test/outages` | The outages in effect, as a JSON array, in the order they were added; `configured` is `true` for those from the configuration file. |
| `DELETE /test/outages/{id}` | Ends an outage. Answers 204; an unknown or used-up `id`: 404. |
| `DELETE /test/outages` | Ends every outage. Answers 204. |
| `POST /test/rate-limits` | Sets a [rate limit](faults.md#rate-limits). JSON body: `endpoints` (as for outages), `limit` (1 to 1000000), `window` (`"1s"` to `"24h"`) and optionally `client_id`. Answers 201 with the rate limit and its `id`. An unknown member or value, or a `client_id` of no client: 400 naming the problem, and nothing is set. |
| `GET /test/rate-limits` | The rate limits in effect, as a JSON array, in the order they were added; `configured` is `true` for those from the configuration file. |
| `DELETE /test/rate-limits/{id}` | Removes a rate limit. Answers 204; an unknown `id`: 404. |
| `DELETE /test/rate-limits` | Removes every rate limit. Answers 204. |
| `GET /test/config` | The running server as a `config.json` (see [Exporting the configuration](configuration.md#exporting-the-configuration)): secrets as `${NAME}` variables, or with `?credentials=true` the stored password hashes, TOTP seeds, passkeys and secrets. Answers 200 with the document. |
| `POST /test/snapshots` | Saves the current state as a [snapshot](#snapshots). JSON body: `name` and optional `sessions` (`true` includes sessions and tokens). Answers 201 `{"name", "created_at", "size", "sessions"}`; 400 for a bad name, 409 when 20 are kept. |
| `GET /test/snapshots` | The snapshots: `{"snapshots": [{"name", "created_at", "size", "sessions"}]}`, by name. |
| `GET /test/snapshots/{name}` | The snapshot's document, a configuration file. 404 for an unknown name. |
| `PUT /test/snapshots/{name}` | Uploads a snapshot document (at most 8 MiB) under the name, replacing one of that name. Answers 201 as saving does, 400 naming the problem, or 409 when 20 are kept and the name is new. |
| `POST /test/snapshots/{name}/restore` | Makes the snapshot the current state. Answers 204; 404 for an unknown name; 400 naming the problem when it no longer checks out against this server's settings; 500 with nothing changed if the store can't be saved. |
| `DELETE /test/snapshots/{name}` | Deletes the snapshot. Answers 204, or 404. |
| `POST /test/token` | Tokens for a configured client and user without signing in. JSON body: `client_id` and `username` (required), `scope` (default `openid`), `amr` (default `["pwd"]`; any of `pwd`, `otp`, `hwk`, `user`), `nonce`, `dpop_jkt` (a [DPoP](oidc.md#dpop) key's thumbprint: the access token is bound to that key, with `token_type` `DPoP`), `x5t_s256` (a TLS client certificate's SHA-256 thumbprint: the access token is bound to that certificate, `cnf.x5t#S256`; see [Mutual TLS](oidc.md#mutual-tls)), `audience` (only with the [Auth0 profile](profiles.md#replacing-auth0): the API, as Auth0's `audience` parameter). The response is the token endpoint's, with a refresh token when `scope` includes `offline_access` (the default `openid` gives none); two factors in `amr` give `acr: "mfa"`. The client's `fault` applies. Unknown client or user: 404; disabled user, unknown `amr`, a `dpop_jkt` or `x5t_s256` that is not 43 base64url characters, `audience` without the Auth0 profile or bad JSON: 400. |
| `POST /test/saml/response` | The SAML Response IdPify would send a configured service provider for a user, without a browser: see [SAML responses](#saml-responses). |
| `GET /test/events` | What IdPify did, for tests to wait on instead of sleeping; with `wait`, a long poll. See [Waiting for events](#waiting-for-events). |
| `GET /test/events/stream` | The same events as Server-Sent Events. |
| `POST /test/users/{username}/sign-in` | A one-time link that signs a browser in as the user, for [browser tests that skip the sign-in pages](#browser-sign-in). JSON body (optional): `amr` (as for `/test/token`, default `["pwd"]`) and `return_to` (a local path, default `/account`). Answers 200 with `{"url": "<issuer>/test/sign-in/<token>", "expires_in": 60}`. Unknown user: 404; disabled user, unknown `amr`, a `return_to` that is not a local path starting with one `/`, or bad JSON: 400. |
| `GET /test/sign-in/{token}` | Opens a [browser sign-in](#browser-sign-in) link, without the key: signs the browser in and redirects (303) to `return_to`, or a 400 page for a used, unknown or expired link. |
| `GET /test/clock` | IdPify's time and how far the [test clock](#test-clock) is moved: `{"now": "<RFC 3339>", "offset": "1h30m0s", "offset_seconds": 5400}`. |
| `POST /test/clock` | Moves the [test clock](#test-clock) forward. JSON body: `advance`, a duration such as `"1h"`, `"90m"` or `"25h"` (more than zero; at most 87600 hours in all). Moves add up. Answers 200 like `GET`; a missing, zero, negative or unreadable `advance`, too much in all, or another member: 400 naming the problem, and the clock does not move. |
| `DELETE /test/clock` | Returns the [test clock](#test-clock) to real time. Answers 204. `/test/reset` and a restart do the same. |

Creating, changing and deleting users through the test API is described under [Provisioning](provisioning.md). Setting `disabled` to `true` with `PATCH /test/users/{username}`, or `DELETE /test/users/{username}`, ends the user's sessions as the admin pages do: each client with a back-channel logout URI gets a logout token and each SAML provider with a SOAP logout URL a LogoutRequest, before the answer.

```sh
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/reset
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"client_id": "app", "username": "bob", "scope": "openid profile offline_access", "amr": ["pwd", "otp"]}' \
  http://localhost:8080/test/token
# CIBA without a browser: find alice's request and allow it
ID=$(curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" "http://localhost:8080/test/ciba?username=alice" | jq -r '.[0].auth_req_id')
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d "{\"auth_req_id\": \"$ID\"}" http://localhost:8080/test/ciba/approve
# Sign alice out everywhere and revoke her refresh tokens
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/users/alice/revoke-sessions
# Make the app's ID tokens expired for the next test, then lock alice
curl -s -X PATCH -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"fault": "expired"}' http://localhost:8080/test/clients/app
curl -s -X PUT -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"attempts": 3, "duration": "1m"}' http://localhost:8080/test/lockout
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/users/alice/lock
```

## OpenAPI description

[`test-api.openapi.json`](test-api.openapi.json) describes every endpoint above in OpenAPI 3.1: paths, parameters, request bodies, answers and the bearer key. It is in the release archives next to these pages, and a running server with the test API on serves it at `GET /test/openapi.json` with `servers` set to its issuer, without the key, so tools can load it by URL:

```sh
curl -s http://localhost:8080/test/openapi.json -o test-api.openapi.json
```

Load it into an HTTP client or an OpenAPI explorer, or generate a client library from it. Send the key as a bearer token with every request except the two keyless ones (the description and the sign-in link). No CORS headers are sent, so an explorer in a browser on another origin can read the file but cannot call the endpoints.

## SAML responses

`POST /test/saml/response` is the SAML counterpart of `/test/token`: it answers with the Response IdPify would post to a service provider after a sign-in, so SP code (signature checks, decryption, attribute mapping, InResponseTo and RelayState handling) can be tested with an HTTP client alone. JSON body:

| Member | |
|---|---|
| `entity_id` | The service provider (required). |
| `username` | The user (required). |
| `acs_url` | One of the SP's ACS URLs (default the first). |
| `in_response_to` | The ID of the AuthnRequest being answered (at most 256 bytes); left out, the Response is IdP-initiated. |
| `relay_state` | Returned as `relay_state`, to post with the Response (at most 8192 bytes). |
| `amr` | As for `/test/token` (default `["pwd"]`); two factors give the REFEDS MFA authentication context. |
| `session_index` | The assertion's SessionIndex (1 to 256 characters); default a new one. |

The answer is 200 with `saml_response` (the Response, base64 as the HTTP-POST binding carries it: post it to `acs_url` as the `SAMLResponse` form field), `acs_url`, `relay_state` when given, `session_index` and `name_id`. The Response is built by the same code as a real sign-in, so the SP's NameID format, signing, encryption and [fault](faults.md) apply. No session is created, so a logout request for that SessionIndex finds none. Unknown SP or user: 404; a disabled user, an ACS URL the SP has not registered, an unknown `amr`, a value over its limit or bad JSON: 400.

```sh
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"entity_id": "http://localhost:4000/saml/metadata", "username": "alice", "in_response_to": "_req1"}' \
  http://localhost:8080/test/saml/response | jq -r .saml_response | base64 -d
```

## Waiting for events

With the test API on, IdPify records what a test may want to wait for, the last 1000 events, in memory:

| Type | When | `client` | `detail` |
|---|---|---|---|
| `sign_in` | A user signs in (the sign-in pages or a [sign-in link](#browser-sign-in)) | The app the sign-in started from, if any | `amr`; `method: "test_link"` for a link |
| `token_issued` | Tokens are issued, by any grant or the authorization endpoint | The client | `grant` (the grant type, or `authorization_endpoint`), `scope` |
| `logout_token_sent` | A back-channel logout token was delivered, or could not be | The client | `status` (or `error`), `confirmed` |
| `saml_logout_sent` | A LogoutRequest went to a service provider | The SP's entity ID | `binding` (`soap`, `redirect`, `post`); `confirmed` for SOAP |
| `ciba_request` | A CIBA request was made | The client | |
| `provisioning_request` | A SCIM request was sent | The provisioning target | `method`, `path`, `status` |
| `outage_used` | An [outage](faults.md#outages) answered a request | The request's client, when the outage names one | `endpoint`, `mode`, `outage` |

Each event also has an increasing `id`, the `time` on IdPify's clock, the `user`'s username where there is one, and the `request_id` of the request it happened in (the `X-Request-Id` of that answer, see [Logging](configuration.md#logging)). No secret, token or code is recorded.

`GET /test/events` answers `{"events": [...], "next": <id>}`. Query parameters:

- `after`: only events after this ID (default 0). Pass the answer's `next` to the next call.
- `type` (comma-separated), `user`, `client`: only matching events.
- `wait`: a duration up to `60s`. When nothing matches yet, IdPify waits until something does or the time is up, then answers (with no events after a timeout).

The answer has `"missed": true` when events after `after` have already left the buffer. `/test/reset` empties it, but IDs keep increasing. A wrong parameter gets 400.

```sh
# The app's back-channel logout endpoint was called, or give up after 10 seconds.
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" \
  "http://localhost:8080/test/events?type=logout_token_sent&client=app&wait=10s" | jq '.events[0].detail'
```

`GET /test/events/stream` sends the same events as Server-Sent Events (`id`, `event` with the type, `data` with the event as JSON), with the same filters, starting after `Last-Event-ID` or `after`, and a comment every 15 seconds to keep the connection open. It ends when IdPify stops.

## Browser sign-in

Browser tests of an app (Playwright, Cypress, Selenium) mostly test the app, not IdPify's sign-in form. `POST /test/users/{username}/sign-in` gives a one-time link; the browser opens it and is signed in, with a normal session, and goes on to `return_to`. Point `return_to` at the app's own authorization request, or open the app after the link, and the app's real authorization code flow runs without the form:

```js
// Playwright
const res = await request.post(`${idp}/test/users/alice/sign-in`, {
  headers: { Authorization: `Bearer ${process.env.IDP_TEST_API_KEY}` },
  data: { amr: ["pwd", "otp"] },
});
await page.goto((await res.json()).url);   // signed in to IdPify, now at /account
await page.goto("http://localhost:3000/"); // the app's sign-in goes through IdPify without a form
```

- **The link** works once, within 60 seconds of IdPify's clock (the [test clock](#test-clock) moves it), without the API key: the random token in it is the credential. A used, unknown or expired link, or one whose user was disabled or deleted meanwhile, gets a 400 page and no session. `/test/reset` forgets unused links.
- **The session** is like one from the sign-in pages: `amr` as asked (`mfa` added for two factors, so MFA policies are met without a second-factor page), `auth_time` now, a `sid` in the app's tokens, sign-out with back- and front-channel logout, revocation, and [`sessions.persist`](configuration.md#sessions-across-restarts). A browser that was signed in as another user is signed in as this one (under the Entra and Google profiles the earlier account stays on the account picker). Consent pages, a client's own MFA step-up rules and everything after sign-in stay as they are.
- **Mind the key:** whoever holds the API key can sign any browser in to any test account. Keep the key and the test API out of shared environments.

## Many users

For load tests and apps that page through users, create them in one call rather than one by one:

```sh
# 500 users, load001 to load500, with the password pw-001 to pw-500
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"count": 500, "username": "load{n}", "password": "pw-{n}", "email": "load{n}@example.com", "groups": ["load"]}' \
  http://localhost:8080/test/users/generate
# users from a CSV file
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: text/csv" \
  --data-binary @users.csv http://localhost:8080/test/users/import
```

- **`{n}`** is the number, with leading zeros to the width of the largest: 500 users from 1 are `001` to `500`.
- **CSV** has a header row naming its columns: `username` (required), `password`, `password_hash`, `email`, `name`, `groups` (separated by `;`), `admin` and `disabled` (`true` or `false`), `mfa`, `id`, `totp_secret`, and `claim:<name>` for a claim with a string value. An empty cell leaves the value unset; an unknown or repeated column is refused.
- **JSON** is a list of users with the members of the configuration file's [`users`](configuration.md#users), so an [export](configuration.md#exporting-the-configuration) or another configuration file can be imported as it is (its other blocks are ignored).
- **All or none:** every user is checked as a user in the configuration file and created in one save; one that is refused, or a username or ID that exists, creates nothing. `${NAME}` in the values is kept as it is, never read from the environment.
- **Provisioning:** each new user is sent to the [provisioning targets](provisioning.md) as a single creation is; the answer sums the requests per target. A failed request does not undo the import.
- **Hashing** is the slow part: each password is hashed with PBKDF2 at [`password_hashing.iterations`](configuration.md), 210000 by default, spread over the CPUs. On a test server with many users, lower it to a few thousand.
- **The admin UI** has the same as **Import** and **Generate** on the Users page, for administrators.

## Snapshots

A snapshot saves the current state under a name, and restoring it brings that state back, so each test can start from a prepared state in one call instead of rebuilding it:

```sh
# once: prepare the state (users, consents, a passkey, an outage...), then save it
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "prepared"}' http://localhost:8080/test/snapshots
# before each test
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/snapshots/prepared/restore
```

- **What a snapshot holds:** the users with their password hashes, TOTP seeds, passkeys and consents; the clients, SAML providers and provisioning targets; the outages (with the requests they have left), rate limits and lockout settings in force. With `"sessions": true` also the sessions, refresh tokens and opaque access tokens, so a restore signs the same browsers in again and keeps the apps' refresh tokens working.
- **Restoring** replaces all of that, all or nothing, and ends every other session and token without notifying anyone, as `/test/reset` does. Sign-ins in progress, codes, pending requests, lockout counts, events and the provisioning log are cleared. The signing keys, the settings, the [test clock](#test-clock) and the snapshots stay. The admin is the configuration file's: its password and settings are kept.
- **Kept in memory,** at most 20, each at most 8 MiB. `/test/reset` keeps them; a restart loses them. To keep one, download it: it is a [configuration file](configuration.md#exporting-the-configuration) with a `snapshot` block, which can be uploaded again or used to start a server (with its sessions, unless a persisted sessions file exists).
- **Uploads are checked** as a configuration before they are kept, against this server's settings (enabled algorithms, the profile's faults). Only the records and state are used, never the settings in the file, and `${NAME}` in it is never read from the server's environment.
- **Mind the contents:** a snapshot holds password hashes, TOTP seeds and secrets, and with sessions live session and refresh tokens. The admin UI's Snapshots page does the same for admins.

## Test clock

`POST /test/clock` moves IdPify's clock forward, so a test sees at once what happens when time passes on the identity provider's side, without waiting or configuring short lifetimes:

```sh
# alice signs in; then two hours pass for IdPify
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"advance": "2h"}' http://localhost:8080/test/clock
# the app's access token is now expired at userinfo and introspection; its refresh token (24 hours) still works
curl -s -X DELETE -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/clock
```

- **What follows the moved clock:** everything IdPify decides and writes. Sessions, sign-ins in progress, codes, refresh tokens, device codes, CIBA requests, pushed requests and opaque access tokens expire by it; userinfo, introspection and the other places that read IdPify's own tokens check their expiry by it; account lockouts end, rate-limit windows turn and scheduled key rotations happen by it; TOTP codes are checked against it (compute them from `now` in `GET /test/clock`); and new tokens, SAML responses and logout messages carry its times, as do the times stored with users (last sign-in, passkey use, consent).
- **What keeps real time:** JWTs and messages that apps make with their own clock: client assertions, request objects, signed CIBA requests, software statements, DPoP proofs, and the `NotOnOrAfter` of a service provider's LogoutRequest. An app's signed requests keep working while the clock is moved. Records' creation times and generated certificates also keep real time.
- **Tokens issued while the clock is moved** carry `iat`, `nbf` and `auth_time` in the app's future, which many libraries refuse beyond a small skew. Move the clock after the test has the tokens it needs, and return it to real time (`DELETE /test/clock` or `/test/reset`) before signing in again.
- **Provisioning cycles** of targets with a [`cycle_interval`](provisioning.md#cycles-and-quarantine), and their quarantine retries, follow the moved clock: `POST /test/clock` runs every one that became due before it answers.
- **Only forward:** the clock moves forward or back to real time, never backwards. The move is kept in memory, so a restart returns to real time; sessions kept in the sessions file keep the moved times they were written with.

