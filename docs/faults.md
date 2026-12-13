# Security testing with faults

Every fault IdPify can inject, what your app must do about each, and a CI sketch that uses them. Why faults matter is under [Security testing in CI](../README.md#security-testing-in-ci).

- [Faults and what your app must do](#faults-and-what-your-app-must-do)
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

**Other faults.** SCIM targets have `wrong_token` and `no_token` ([Provisioning (SCIM)](provisioning.md)). Each emulation profile adds faults for its own claims: Cognito's `token_use`, Okta's `scp` and `groups`, Auth0's audience, permissions and organization, Google's `hd`, `email_verified`, issuer form and refresh token, and Firebase's project. They are listed with each profile under [Emulation profiles](profiles.md). To test key rotation, use `/test/keys/rotate` and `/test/keys/retire` ([Rotating the signing key](signing-keys.md#rotating-the-signing-key)).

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
