# Security testing with faults

Every fault IdPify can inject, what your app must do about each, and a CI sketch that uses them. Why faults matter is under [Security testing in CI](../README.md#security-testing-in-ci).

- [Faults and what your app must do](#faults-and-what-your-app-must-do)
- [Outages](#outages)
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
| `wrong_alg` | Tokens signed by a published key, but not with the client's algorithm | Accept only the registered algorithm. |
| `missing_nonce`, `wrong_nonce` | An ID token without `nonce`, or with `wrong-<nonce>` | Compare `nonce` with the one you sent. |
| `wrong_hash` | `at_hash` and `c_hash` that don't match | Check them when they are present. |
| `dpop_wrong_jkt`, `dpop_no_cnf` | With a DPoP proof only: an access token bound to another key, or not bound at all | In the API, match the proof's key against `cnf.jkt`, and refuse a `DPoP` token without `cnf`. |

The algorithm faults are described in detail under [Algorithm faults](signing-keys.md#algorithm-faults).

**Logout and notification faults** (tokens stay correct):

| Fault | What IdPify sends | What your app must do |
|---|---|---|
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

**Other faults.** SCIM targets have `wrong_token` and `no_token` ([Provisioning (SCIM)](provisioning.md)). Each emulation profile adds faults for its own claims: Entra's groups overage, Cognito's `token_use`, Okta's `scp` and `groups`, Auth0's audience, permissions and organization, Google's `hd`, `email_verified`, issuer form and refresh token, and Firebase's project. They are listed with each profile under [Emulation profiles](profiles.md). To test key rotation, use `/test/keys/rotate` and `/test/keys/retire` ([Rotating the signing key](signing-keys.md#rotating-the-signing-key)).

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
