# Security testing with faults

Every fault IdPify can inject, what your app must do about each, and a CI sketch that uses them. Why faults matter is under [Security testing in CI](../README.md#security-testing-in-ci).

- [Faults and what your app must do](#faults-and-what-your-app-must-do)
- [Outages](#outages)
- [Rate limits](#rate-limits)
- [Account lockout](#account-lockout)
- [A CI sketch](#a-ci-sketch)

## Faults and what your app must do

**Token faults** (ID and access tokens):

| Fault | What IdPify sends | What your app must do |
|---|---|---|
| `expired` | Tokens issued two hours ago that expired an hour ago | Check `exp`. |
| `wrong_audience` | `aud` is `urn:idpify:wrong-audience` | Accept an ID token only with its client ID in `aud`, and an access token only with the API's. |
| `wrong_issuer` | `iss` with `/wrong-issuer` appended | Compare `iss` with the configured issuer exactly. |
| `bad_signature` | Tokens with a tampered signature | Verify every signature. |
| `unknown_kid` | Validly signed tokens with a `kid` that no published key has | Refetch the JWKS at most once, then refuse. |
| `alg_none` | Unsigned tokens (`alg` `none`) | Never accept `none`. |
| `alg_hs256` | HMAC tokens keyed with IdPify's RSA public key | Take the algorithm from your configuration or the JWK, never from the token. |
| `alg_hs256_secret` | HMAC tokens keyed with the client's own secret, for a client set to an asymmetric algorithm | Accept only the registered algorithm. |
| `wrong_alg` | Tokens signed by a published key, but not with the client's algorithm | Accept only the registered algorithm. |
| `missing_nonce`, `wrong_nonce` | An ID token without `nonce`, or with `wrong-<nonce>` | Compare `nonce` with the one you sent. |
| `wrong_hash` | `at_hash` and `c_hash` that don't match | Check them when they are present. |
| `dpop_wrong_jkt`, `dpop_no_cnf` | With a DPoP proof only: an access token bound to another key, or not bound at all | In the API, match the proof's key against `cnf.jkt`, and refuse a `DPoP` token without `cnf`. |
| `mtls_wrong_x5t`, `mtls_no_cnf` | For [certificate-bound](oidc.md#mutual-tls) tokens only: an access token bound to another certificate, or not bound at all | In the API, match the thumbprint of the connection's client certificate against `cnf.x5t#S256`, and refuse an unbound token from a client that should have bound ones. |

The algorithm faults are described in detail under [Algorithm faults](signing-keys.md#algorithm-faults).

**Logout and notification faults** (tokens stay correct):

| Fault | What IdPify sends | What your app must do |
|---|---|---|
| `jarm_expired`, `jarm_wrong_audience`, `jarm_wrong_issuer`, `jarm_bad_signature`, `jarm_alg_none` | A [JARM](oidc.md#signed-authorization-responses-jarm) response JWT that is expired, for another audience or issuer, badly signed, or unsigned (`alg` `none`); the code inside is good | Refuse the response and don't redeem the code. |
| `authz_no_iss`, `authz_wrong_iss` | An authorization response (code or error, in the query, the fragment or a form post) without `iss`, or with an `iss` that is not the issuer (RFC 9207); the code inside is good. A [JARM](oidc.md#signed-authorization-responses-jarm) response is unchanged. | Refuse the response and don't redeem the code; [FAPI 2.0](oidc.md#fapi-20) and mix-up defences require the `iss` check. |
| `id_token_unencrypted`, `id_token_wrong_key` | For a client with [ID token encryption](oidc.md#encrypted-id-tokens-and-signed-userinfo): a plain signed ID token, or one encrypted to a key that is not the client's (under its `kid`). | Refuse an ID token that is not encrypted when you asked for encryption; treat one that does not decrypt as invalid. |
| `userinfo_unsigned`, `userinfo_bad_signature` | For a client with [signed userinfo](oidc.md#encrypted-id-tokens-and-signed-userinfo): userinfo as plain JSON, or a JWT whose signature does not verify. | Refuse a userinfo answer that is not a JWT verifying with the JWKS when you asked for one. |
| `logout_expired`, `logout_wrong_audience`, `logout_wrong_issuer`, `logout_bad_signature`, `logout_nonce` | A [back-channel logout token](oidc.md#back-channel-logout) that is expired, for another audience or issuer, badly signed, or carries a `nonce` | Answer with an error and keep the session. |
| `frontchannel_wrong_iss`, `frontchannel_wrong_sid` | A [front-channel logout](oidc.md#front-channel-logout) frame with a wrong `iss`, or the `sid` of no session | End no session. |
| `ciba_ping_wrong_token`, `ciba_ping_missing` | A [CIBA](oidc.md#ciba) ping with another bearer token, or none | Refuse the ping and keep polling. |

**SAML faults** (per SP):

| Fault | What IdPify sends | What your app must do |
|---|---|---|
| `expired` | An assertion whose validity ended an hour ago | Check `NotBefore` and `NotOnOrAfter`. |
| `wrong_audience` | An audience of `urn:idpify:wrong-audience` | Check that the audience is your entity ID. |
| `wrong_issuer` | The issuer with `/wrong-issuer` appended | Check the `Issuer`. |
| `bad_signature` | A tampered NameID (or `SessionIndex`, when the NameID is encrypted) under a valid-looking signature | Verify the signature. |
| `unsigned` | Neither the Response nor the Assertion signed | Require a signature. |

**Other faults.** SCIM targets have `wrong_token` and `no_token` ([Provisioning (SCIM)](provisioning.md)). Each emulation profile adds faults for its own claims: Entra's groups overage, Cognito's `token_use`, Okta's `scp` and `groups`, Auth0's audience, permissions and organization, Google's `hd`, `email_verified`, issuer form and refresh token, Firebase's project, Keycloak's audience and roles, Apple's string booleans and missing `user` field, B2C's policy claim, AD FS's access token issuer and `upn`, and GitHub's email addresses. They are listed with each profile under [Emulation profiles](profiles.md). To test key rotation, use `/test/keys/rotate` and `/test/keys/retire` ([Rotating the signing key](signing-keys.md#rotating-the-signing-key)).

## Outages

The faults above break what IdPify answers. Outages break whether it answers, so you can test an app against a provider that is slow or down: discovery failing at start, the token endpoint failing in the middle of a sign-in, a key set that times out.

An outage names one or more endpoints and a mode:

| Endpoint | Paths |
|---|---|
| `discovery` | `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` |
| `jwks` | `/jwks` |
| `token` | `/token` |
| `userinfo` | `/userinfo` |
| `introspect` | `/introspect` |
| `revoke` | `/revoke` |
| `par` | `/par` |
| `device_authorization` | `/device_authorization` |
| `saml_metadata` | `/saml/metadata` |

Each endpoint also covers the active [emulation profile](profiles.md)'s paths for the same endpoint: Entra's tenant token path is `token`, Google's certificate map and Firebase's are `jwks`, and so on. Sign-in, `/authorize`, SAML SSO and logout, the account and admin pages and the test API are never affected.

| Mode | What the app sees | Settings |
|---|---|---|
| `delay` | The normal answer, late. | `delay_ms`, from 1 to 120000 |
| `status` | An HTTP error, `{"error": "temporarily_unavailable"}` for 503 and `{"error": "server_error"}` for the others. The request is not handled, so a code is not used up. | `status`: 500, 502, 503 or 504; optionally `retry_after` in seconds, sent as `Retry-After` |
| `drop` | The connection closed with no answer. The request is not handled. | none |
| `hang` | No answer until the app gives up, at most 5 minutes; then the connection is closed. The request is not handled. | none |
| `garbage` | The status and headers of the real answer with only the first half of its body, so it is not valid JSON or XML. The request is handled: a code is used up, as when an answer is lost after the provider did the work. | none |

Two settings fit every mode:

- **`client_id`** limits the outage to requests that name that client. That is the user name of Basic authentication, the `client_id` of the form or JSON body, or at userinfo the client the access token was issued to. Discovery, key sets and metadata name no client, so a limited outage never affects them.
- **`count`** ends the outage after that many affected requests. Without it, the outage lasts until it is ended.

When several outages match a request, one limited to the client wins, else the one added first. Each affected request is logged with the outage's ID, the endpoint and the mode. The status body is the same under every profile: a real outage usually answers from a load balancer or gateway, not from the provider's own code.

**Three ways to start one**, with the same settings and checks:

- **The test API:** `POST /test/outages` with the outage as JSON, `GET` to list, `DELETE /test/outages/{id}` or `DELETE /test/outages` to end ([Test API](test-api.md)).
- **The admin UI:** **Outages** in the sidebar lists the outages in effect, adds one and ends one or all. While any is active, the overview says so.
- **The configuration file:** `outages`, a list of outages in effect from start ([Configuration](configuration.md)).

Outages are kept in memory. A restart, and `/test/reset`, bring back exactly the ones in the configuration file, with their full counts.

```sh
# The token endpoint fails once with 503, in the middle of a sign-in
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"endpoints": ["token"], "mode": "status", "status": 503, "retry_after": 5, "count": 1}' \
  http://localhost:8080/test/outages
```

## Rate limits

Hosted providers answer 429 Too Many Requests to apps that poll, refresh or fetch too often. A rate limit makes IdPify do the same, so you can test that your app backs off, honours `Retry-After` and caches what it should.

A rate limit names one or more of the [outage endpoints](#outages) (with the same profile paths), a number of requests `limit` (1 to 1000000) and a `window` (`"1s"` to `"24h"`), and optionally a `client_id`:

- **Counting:** each client is counted on its own, as outages identify it; requests that name no client (discovery, key sets, metadata) share one count. With `client_id`, only that client's requests are counted and limited.
- **Windows** start on the clock: a `1m` window on the minute, a `1h` window on the hour (UTC). Counts start again in each window.
- **Over the limit:** 429 with `Retry-After`, the seconds until the window ends, and `{"error": "temporarily_unavailable", "error_description": "rate limit of 2 requests per 1m reached; retry after 50 seconds"}`. The request is not handled and not counted, so a code is not used up.
- **Several limits** on an endpoint all count; a request over any of them is refused.
- **Providers' forms:** under the [Okta profile](profiles.md#replacing-okta) the 429 body is Okta's `E0000047` error, and every answer of a limited endpoint carries `X-Rate-Limit-Limit`, `X-Rate-Limit-Remaining` and `X-Rate-Limit-Reset` (the window's end, in epoch seconds), as Okta's SDKs read them. Under the [Auth0 profile](profiles.md#replacing-auth0) the answers carry `x-ratelimit-limit`, `x-ratelimit-remaining` and `x-ratelimit-reset`; Auth0 doesn't document its 429 body for these endpoints, so it is IdPify's. Entra documents only the status and `Retry-After`, which every profile sends. With several limits the headers describe the one with the fewest requests left.
- Rate limits come before outages: a refused request uses up no outage.

**Three ways to set one**, as for outages: `POST /test/rate-limits` ([Test API](test-api.md)), **Rate limits** in the admin sidebar, or `rate_limits` in the configuration file ([Configuration](configuration.md)). They are kept in memory; a restart or `/test/reset` brings back exactly the configured ones, with nothing counted.

```sh
# At most 2 token requests a minute per client
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"endpoints": ["token"], "limit": 2, "window": "1m"}' \
  http://localhost:8080/test/rate-limits
```

## Account lockout

Hosted providers lock an account for a while after too many wrong passwords. With `lockout` in the configuration file IdPify does the same, so you can test what your app shows and that it stops retrying:

```json
"lockout": {"attempts": 5, "duration": "1m"}
```

- **Counted:** wrong passwords for an existing user, at the sign-in page, the test-mode [password grant](configuration.md) and the Firebase Identity Toolkit's `signInWithPassword`. Unknown usernames are not counted. Second-factor codes and passkeys are not counted.
- **Locked:** after `attempts` (1 to 100) wrong passwords in a row, the account is locked for `duration` (`"1s"` to `"24h"`). Every password attempt is then refused, the correct password included, and not counted.
- **After the lockout** the next wrong password locks the account again, as Entra and Cognito do. A successful sign-in sets the count to zero.
- **Longer each time:** with `max_duration` (from `duration` to `"24h"`), each lockout after the first lasts twice as long as the one before, up to `max_duration`: `{"attempts": 10, "duration": "1m", "max_duration": "15m"}` locks for 1, 2, 4, 8, 15, 15, … minutes. Entra and Cognito lengthen repeated lockouts too (Entra does not say by how much; Cognito doubles per failure up to about 15 minutes). A successful sign-in starts again at `duration`.
- **Unlocking:** the user's admin page shows **Locked until …** with an **Unlock** button; the test API has [`POST /test/users/{username}/unlock`](test-api.md). `/test/reset` and a restart unlock every account.
- **From a test:** [`POST /test/users/{username}/lock`](test-api.md) locks an account as the wrong passwords would, and `PUT` and `DELETE /test/lockout` turn lockout on with other settings or off for the tests that follow; `GET /test/lockout` lists the locked accounts. `/test/reset` restores the configured settings.
- Without `lockout` no account is ever locked, unless a test turns it on.

What a locked account gets:

| Where | IdPify | Entra profile | Okta profile | Auth0 profile |
|---|---|---|---|---|
| Sign-in page (401) | "This account is locked after too many failed sign-ins. Try again in 60 seconds." | "Your account is temporarily locked to prevent unauthorized use. Try again later, and if you still have trouble, contact your admin." | "Incorrect username or password." | "Your account has been blocked after multiple consecutive login attempts." |
| Password grant | 400 `invalid_grant`, "the account is locked after too many failed sign-ins; try again in 60 seconds" | At the tenant token paths 400 `invalid_grant` with `AADSTS50053` in Entra's error shape | 400 `invalid_grant`, "incorrect username or password" | 429 `too_many_attempts` with the text above |

Okta hides lockouts by default (a password policy shows them only with "Show lockout failures"), so under the Okta profile a locked account looks like a wrong password. Under the Firebase profile `signInWithPassword` answers 400 `TOO_MANY_ATTEMPTS_TRY_LATER : We have blocked all requests from this device due to unusual activity. Try again later.` Under the other profiles the answers are IdPify's.

The providers differ in ways IdPify does not copy: Entra counts a repeated identical wrong password once, Cognito lengthens the wait with each wrong password rather than each lockout, and Auth0 blocks a user from one IP address. IdPify's lockout is per account.

## A CI sketch

Seed the API, the app's normal client and one client per fault. Faulty clients share the app's redirect URI:

```json
{
  "issuer": "http://localhost:8080",
  "in_memory": true,
  "admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
  "test_mode": {"api_key": "${IDP_TEST_API_KEY}"},
  "users": [{"id": "alice-1", "username": "alice", "password": "alice-pass"}],
  "clients": [
    {"client_id": "orders", "client_secret": "${IDP_CLIENT_SECRET}", "api_scopes": ["read"]},
    {"client_id": "app", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["http://localhost:3000/callback"]},
    {"client_id": "app-expired", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["http://localhost:3000/callback"], "fault": "expired"},
    {"client_id": "app-bad-signature", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["http://localhost:3000/callback"], "fault": "bad_signature"},
    {"client_id": "app-wrong-audience", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["http://localhost:3000/callback"], "fault": "wrong_audience"},
    {"client_id": "app-alg-none", "client_secret": "${IDP_CLIENT_SECRET}", "redirect_uris": ["http://localhost:3000/callback"], "fault": "alg_none"}
  ]
}
```

Then, in the pipeline (here the API under test runs at `http://localhost:4000`):

```sh
idpify -config ci.json &
until curl -sf http://localhost:8080/healthz; do sleep 1; done

auth="Authorization: Bearer $IDP_TEST_API_KEY"
curl -sf -X POST -H "$auth" http://localhost:8080/test/reset   # before each test

# API tests without a browser: an access token for the orders API from each client
for client in app app-expired app-bad-signature app-wrong-audience app-alg-none; do
  token=$(curl -sf -H "$auth" -H "Content-Type: application/json" \
    -d "{\"client_id\": \"$client\", \"username\": \"alice\", \"scope\": \"api://orders/read\"}" \
    http://localhost:8080/test/token | jq -r .access_token)
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" http://localhost:4000/orders)
  echo "$client: $code"   # expect 200 for app and 401 for every fault
done
```

Example: [`examples/ci-security-faults`](../examples/ci-security-faults/), with a small API that refuses every fault and a naive one that the check catches.

For the app's own sign-in, run the browser test once per client ID, or keep one client and take its fault from the job: `"fault": "${IDP_FAULT:-}"` in the config, and a job matrix over `IDP_FAULT` values such as `expired`, `wrong_issuer`, `bad_signature`, `wrong_nonce`, `alg_none`, `alg_hs256` and `wrong_alg`. With `in_memory`, each start applies the file, so each job gets its fault. The test asserts that the app shows an error and creates no session.
