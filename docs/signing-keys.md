# Signing keys

How the signing keys are rotated, which algorithm signs which token, and the algorithm faults.

- [Rotating the signing key](#rotating-the-signing-key)
  - [Scheduled rotation](#scheduled-rotation)
- [Signing algorithms](#signing-algorithms)
- [Algorithm faults](#algorithm-faults)

IdPify signs tokens and SAML messages with keys it generates (or that you configure with `signing.key`, `signing.certificate` and `signing.keys`), and publishes them in `/jwks` and the SAML metadata.

## Rotating the signing key

Real identity providers rotate their signing keys, and apps that cache the JWKS or the SAML metadata often break when they do. IdPify rotates when your test says so, with the [test API](test-api.md) or the "Signing keys" card on the admin overview, and, if you set a [schedule](#scheduled-rotation), on its own:

```sh
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/keys/rotate
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/keys/retire
```

- **After a rotation** a new key signs every token, assertion, SAML response and logout message. The JWKS (`/jwks`) and the SAML metadata list both keys, the new one first, so tokens and responses signed just before still verify. Rotating again drops the oldest key: by default there are never more than two per algorithm (see [Several previous keys](#several-previous-keys)). With [several algorithms](#signing-algorithms) enabled, every algorithm gets a new key at once and keeps its old one as the previous key; the JWKS then lists the current keys first (RS256, PS256, ES256, …), then the previous ones. The SAML metadata only ever has the RS256 certificates.
- **After retiring** only the current key of each algorithm is published. Every algorithm that still has previous keys loses them all, also when another has none (after a restart with a configured `signing.key`, RS256 has lost its rotation while generated PS256 and ES256 keys kept theirs); only when no algorithm has a previous key does retiring change nothing. Access tokens and ID token hints signed with the retired key are refused (userinfo 401, introspection `active: false`), so you can test that your app refetches the JWKS or metadata and stops trusting the old key.
- **Key IDs** are derived from each key, so a key keeps its `kid` across restarts.
- **Caching:** `/jwks` may be cached for 5 minutes (`Cache-Control: public, max-age=300`). That is part of what you are testing; rotate before your app first fetches it if you want an immediate miss.
- **Storage:** with a generated key and a `data_dir`, the rotation survives a restart (the previous key is in `signing_key_previous.pem` and `signing_cert_previous.pem`, older ones in `signing_key_previous_2.pem` and on; retiring deletes them). The keys of other algorithms are saved the same way (`signing_key_es256_previous.pem`, `signing_key_es256_previous_2.pem`, …). In memory, or with a configured `signing.key` or `signing.keys` entry, a rotation of that key lasts until the next start, which returns to the configured key; nothing is written to the data directory for it. If any key file can't be written, no algorithm changes. `/test/reset` leaves the keys as they are.
- **Fault `unknown_kid`:** a client with this fault gets tokens validly signed with the current key but carrying a `kid` that is in no published key set, to test that your app refuses a key it can't find even after refetching the JWKS.

Example: [`examples/oidc-key-rotation`](../examples/oidc-key-rotation/).

### Several previous keys

Entra ID and Google often publish three or more keys at once, and a token signed with any of them is valid. To test an app against a longer key set, keep more replaced keys:

```json
"signing": {"previous_keys": 3}
```

- **`previous_keys`** (1 to 5, default 1): how many replaced keys each algorithm keeps published. Each rotation adds the key it replaces and drops the oldest beyond the limit. The JWKS lists the current keys, then the newest previous key of each algorithm, then the next older ones; the SAML metadata lists every RS256 certificate, newest first, and SAML logout decryption tries them all.
- **Retiring** still removes all previous keys. With a [schedule](#scheduled-rotation), each previous key is retired `keep_previous` after the rotation that replaced it, so several stay published only when `keep_previous` is longer than `every` (at most `every` × `previous_keys`).
- **Answers:** the test API's key answers keep `previous` (the newest previous key) and add `older`, the others newest first; the admin overview lists them as "Older key IDs".
- **Lowering it:** a smaller `previous_keys` at the next start drops the oldest stored keys and their files.

### Scheduled rotation

Hosted providers rotate on their own, and an app that fetched the JWKS once breaks days later. To find that in a long-running test or development setup, give the keys a schedule:

```json
"signing": {"rotation": {"every": "24h", "keep_previous": "2h"}}
```

- **`every`** (at least `1m`): every algorithm's key is rotated, as by hand, once that long has passed since the last rotation, or since the start when there was none. A rotation by hand restarts the schedule.
- **`keep_previous`** (optional, at most `every`, or `every` × [`previous_keys`](#several-previous-keys)): each previous key is retired that long after the rotation that replaced it. The default is the longer of `tokens.access_token_ttl` and `tokens.id_token_ttl`, at most `every`, so a token signed just before a rotation verifies until it expires.
- **Shown** on the admin overview's "Signing keys" card (the next rotation and, while a previous key is published, when it is retired) and in the test API's key answers as `next_rotation` and `previous_retires`.
- **Restarts:** with generated keys in a `data_dir`, the time of the last rotation is kept in `signing_rotation.json`, so a restart keeps the schedule, and a rotation that fell due while the server was down happens within a second of the start. With a configured `signing.key` or in memory, the schedule starts again at each start.
- **Failures:** a scheduled rotation or retirement whose keys can't be saved changes nothing, is logged, and is tried again a minute later.

Without `signing.rotation` nothing rotates on its own, and a previous key from a rotation by hand stays until you retire it.

## Signing algorithms

Tokens are signed with RS256 unless you ask for more. Many providers and profiles use other algorithms (FAPI 2.0 allows only PS256, ES256 and EdDSA; Okta, Auth0, Keycloak and Ping let a client choose), and an app that has only seen RS256 can break on its first ES256 token. Turn on PS256, ES256, RS384, RS512, ES384 or EdDSA (Ed25519) in the configuration:

```json
"signing": {"algorithms": ["RS256", "ES256", "PS256"]}
```

- **Keys:** each algorithm has its own key: RS256, PS256, RS384 and RS512 separate 2048-bit RSA keys, ES256 a P-256 key, ES384 a P-384 key, EdDSA an Ed25519 key (`kty` `OKP`, `crv` `Ed25519`). The JWKS lists every key with its `alg`, the current keys first in the order RS256, PS256, ES256, RS384, RS512, ES384, EdDSA, so a client that takes the first key still gets the RS256 one. Discovery lists the enabled algorithms in `id_token_signing_alg_values_supported`.
- **Storage:** generated keys live next to the RS256 key in `data_dir`, as `signing_key_<alg>.pem` (`signing_key_ps256.pem`, `signing_key_eddsa.pem`, …; PKCS#8, owner-readable). With `in_memory` they are new on every start. Files of an algorithm you turn off are left on disk and not loaded, so turning it on again brings the same key back.
- **Configured keys:** `signing.keys` gives a PEM file per algorithm (`{"ES256": "ec.pem"}`), used as it is, also in memory, and never written. A key of the wrong type (an RSA key for ES256, a P-384 key for ES256, a P-256 key for ES384, anything but Ed25519 for EdDSA, RSA under 2048 bits) or a missing file stops startup naming the algorithm and the file.
- **Per client:** `id_token_signed_response_alg` picks the algorithm of a client's ID tokens, and `access_token_signed_response_alg` that of the access tokens addressed to it. Both default to RS256 and are set in the configuration or on the admin client form; [dynamic registration](oidc.md#dynamic-client-registration) accepts and returns `id_token_signed_response_alg` (an algorithm that is not enabled, or `none`, gets `invalid_client_metadata`).
- **Which token uses which:**

  | Token | Algorithm |
  |---|---|
  | ID token | the requesting client's `id_token_signed_response_alg` |
  | Access token for the client itself (code flow, refresh, `client_credentials`, device flow, `/test/token`) | the requesting client's `access_token_signed_response_alg` |
  | Access token for an API (`api://api-b/read`, token exchange, on-behalf-of) | the API's `access_token_signed_response_alg`: the API decides, since it is the one that validates it |
  | Back-channel logout token | the receiving client's `id_token_signed_response_alg` |

- **Token hashes:** `at_hash` and `c_hash` use the hash of the client's ID token algorithm, as OIDC Core requires: SHA-256 for RS256, PS256, ES256 and HS256, SHA-384 for RS384 and ES384, SHA-512 for RS512. OIDC Core names no hash for EdDSA; IdPify uses SHA-512 for Ed25519, as node-oidc-provider and openid-client do.
- **Client JWTs:** the same algorithms (all but HS256) are accepted in `private_key_jwt` assertions, request objects and DPoP proofs; see [Key-based clients](oidc.md#key-based-clients) and [DPoP](oidc.md#dpop).
- **An algorithm turned off:** a configured client that uses it stops startup. So does a client saved in the admin UI or registered with it, with a message naming the client: tokens never quietly fall back to RS256. Turn the algorithm on again, change the client while it is on, or edit `store.json`.
- **SAML stays RSA:** assertions, responses, logout messages and the metadata use the RS256 key and its certificate with RSA-SHA256, whatever is enabled for tokens.
- **IdPify's own checks:** userinfo, introspection, ID token hints and token exchange accept a token only when the published key its `kid` names has the token's `alg`. `none` and HMAC are never accepted, except an [HS256 ID token](#hs256-id-tokens) coming back as a hint.

### HS256 ID tokens

OpenID Connect also lets a provider sign a client's ID tokens with HS256, an HMAC keyed with the client's own secret (OIDC Core 10.1), and Auth0 offers it. To test an app that expects them, enable HS256 and set it on the client:

```json
"signing": {"algorithms": ["RS256", "HS256"]},
"clients": [{"client_id": "web", "client_secret": "a-secret-of-at-least-32-characters", "redirect_uris": ["https://app.test/cb"],
             "id_token_signed_response_alg": "HS256"}]
```

- **The tokens:** the client's ID tokens, from every grant and from the implicit and hybrid responses, have `alg` `HS256`, `typ` `JWT` and no `kid`, and their signature is HMAC-SHA256 keyed with the bytes of `client_secret`. Its [back-channel logout tokens](oidc.md#back-channel-logout) are signed the same way. Its access tokens keep an asymmetric algorithm.
- **No key:** HS256 has no key of its own. Nothing is generated or published in the JWKS, and `signing.keys` refuses an `HS256` entry. Discovery lists `HS256` in `id_token_signing_alg_values_supported` when it is enabled and the profile allows it.
- **Where it can be set:** the configuration, the admin client form (the ID token select offers it once enabled), the test API's [client call](test-api.md) and [dynamic registration](oidc.md#dynamic-client-registration).
- **When it is refused:** for a public client and a `private_key_jwt` client, which have no secret; for a configured secret shorter than 32 characters (HS256 needs a 256-bit key), which the admin form and registration instead replace with a new one, shown as usual; for `access_token_signed_response_alg`, as the API that checks an access token cannot know the client's secret; and under the Entra, Cognito, Okta, Google and Firebase profiles, whose providers do not sign ID tokens with HS256. It is allowed without a profile and under Auth0. A stored client set to HS256 without such a secret stops startup.
- **ID token hints:** when one of these ID tokens comes back as `id_token_hint` (sign-out, Auth0's logout, CIBA), IdPify verifies it with the secret of the client it is addressed to, and only if that client is set to HS256: the token's header never decides. After the client's secret changes, or the client is switched to another algorithm, its older HS256 ID tokens no longer work as hints.

## Algorithm faults

Four client [faults](configuration.md#clients) issue ID and access tokens with wrong algorithms, so you can test the classic algorithm attacks against your app. The claims are correct, `at_hash` matches the access token the client gets, and IdPify's own userinfo refuses all four.

| Fault | What the tokens are | What your app should do |
|---|---|---|
| `alg_none` | Unsigned: header `{"alg":"none","typ":...}` without `kid`, and an empty third part. | Refuse it. Never accept `none`, whatever the header says. |
| `alg_hs256` | `alg` `HS256` with the RS256 key's `kid`, an HMAC-SHA256 keyed with the PEM of the current RS256 public key (`-----BEGIN PUBLIC KEY-----`, 64-character lines, final newline, as most libraries write the JWK). A verifier that takes the algorithm from the header and the "key" as bytes accepts it: the key-confusion attack. | Refuse it. Take the algorithm from your configuration or the JWK, never from the token, and never use a public key as an HMAC secret. |
| `alg_hs256_secret` | `alg` `HS256` without `kid`, an HMAC-SHA256 keyed with the client's own secret, while the client is set to an asymmetric algorithm. A library that takes the algorithm from the header and is configured with the client secret (for HS256 tokens or `client_secret_jwt`) accepts it. Needs a client with a secret, and is refused for a client whose ID tokens are already [HS256](#hs256-id-tokens). | Refuse it: accept only the algorithm the client registered, so a token MACed with your secret is not an ID token you trust. |
| `wrong_alg` | Validly signed by a published key, but not with the client's algorithm: for an RS256 client a PS256 (RSA-PSS) signature by the RS256 key under its `kid`; for PS256, RS384 and RS512, a PKCS#1 v1.5 SHA-256 (RS256) signature by the client's own key under its `kid`; for ES256, ES384, EdDSA and HS256, an ordinary RS256 token (the access token, which IdPify's endpoints must refuse too, gets the PSS signature by the RS256 key instead). | Refuse it: accept only the algorithm the client registered (or the JWK declares), not any algorithm your library supports. |
