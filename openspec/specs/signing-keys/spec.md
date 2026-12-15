# signing-keys Specification

## Purpose
The keys IdPify signs with: the RS256, PS256 and ES256 algorithms, their published key set, and rotating and retiring keys.

## Requirements
### Requirement: Signing algorithms are enabled in the configuration
The system SHALL sign with RS256 always and with each of PS256 and ES256 listed in `signing.algorithms`, each algorithm with its own key: a generated key (an RSA key of 2048 bits or more for PS256, a P-256 key for ES256) or one configured in `signing.keys`. Any other algorithm name, or a configured key of the wrong type, MUST stop startup naming the setting.

#### Scenario: Extra algorithms enabled
- **GIVEN** `signing.algorithms` `["RS256","ES256","PS256"]`
- **WHEN** the server starts and a client reads `/jwks`
- **THEN** `keys` holds three keys with `alg` `RS256` (`kty` `RSA`), `PS256` (`kty` `RSA`, another modulus) and `ES256` (`kty` `EC`, `crv` `P-256`), each with `use` `sig` and its own `kid`

#### Scenario: Default
- **GIVEN** no `signing.algorithms`
- **WHEN** a client reads `/jwks`
- **THEN** `keys` holds exactly one key, with `alg` `RS256`

#### Scenario: Unknown algorithm
- **WHEN** `signing.algorithms` is `["RS256","HS256"]` or `["ES384"]`
- **THEN** startup fails naming `signing.algorithms` and the accepted values `RS256`, `PS256`, `ES256`

#### Scenario: Configured keys
- **GIVEN** `signing.algorithms` `["ES256"]` and `signing.keys` `{"ES256": "<path to a P-256 PKCS#8 PEM>"}`
- **WHEN** the server starts twice with in-memory storage
- **THEN** the ES256 key in the JWKS has the same `kid` and coordinates both times, and nothing is written to the data directory for it

#### Scenario: Configured key of the wrong type
- **WHEN** `signing.keys` gives an RSA key for `ES256`, a P-384 key for `ES256`, a 1024-bit RSA key for `PS256`, a missing file, or a key for an algorithm not in `signing.algorithms`
- **THEN** startup fails naming the algorithm and the file

#### Scenario: Generated keys survive a restart
- **GIVEN** on-disk storage with `signing.algorithms` `["ES256","PS256"]`
- **WHEN** the server restarts
- **THEN** the JWKS lists the same three keys, and the new key files are readable only by the owner

### Requirement: Clients choose their token algorithms
A client SHALL accept `id_token_signed_response_alg` and `access_token_signed_response_alg` from the configuration and the admin client form, and `id_token_signed_response_alg` from dynamic registration, which SHALL return it. Each defaults to RS256 and MUST be an enabled algorithm; otherwise loading fails, the form answers 400 and registration answers 400 `invalid_client_metadata`, each naming the enabled algorithms.

#### Scenario: ID token algorithm in the configuration
- **GIVEN** ES256 enabled and client `web` with `id_token_signed_response_alg` `ES256`
- **WHEN** `web` completes the code flow
- **THEN** the ID token's header has `alg` `ES256` and the `kid` of the ES256 key, and its signature verifies with that key

#### Scenario: Registration
- **GIVEN** registration on and PS256 enabled
- **WHEN** an app registers with `id_token_signed_response_alg` `PS256`, another with `ES256`, and another with `none`
- **THEN** the first answer is 201 carrying `PS256`, and the other two are 400 `invalid_client_metadata`

#### Scenario: Algorithm not enabled
- **GIVEN** only RS256 enabled
- **WHEN** a configured client has `id_token_signed_response_alg` `ES256`, or an administrator saves a client with access token algorithm `PS256`
- **THEN** loading fails naming the client and the setting, and the form answers 400 naming the enabled algorithms and saves nothing

#### Scenario: Stored client after an algorithm is turned off
- **GIVEN** a client saved in the admin UI with ID token algorithm `ES256`
- **WHEN** the server restarts without `ES256` in `signing.algorithms`
- **THEN** startup fails naming the client and saying to enable ES256 or change the client

### Requirement: Access tokens follow the algorithm of their audience
An access token SHALL be signed with the `access_token_signed_response_alg` of the client it is addressed to: the API's client when the scope names an API, otherwise the requesting client. ID tokens MUST use the requesting client's `id_token_signed_response_alg`.

#### Scenario: Token for an API
- **GIVEN** ES256 enabled, client `api-b` exposing `read` with access token algorithm `ES256`, and client `web` with the defaults
- **WHEN** `web` is issued tokens for `openid api://api-b/read`
- **THEN** the access token has `alg` `ES256` and the ID token `alg` `RS256`

#### Scenario: Token for the client itself
- **GIVEN** PS256 enabled and client `svc` with access token algorithm `PS256`
- **WHEN** `svc` requests `client_credentials`
- **THEN** the access token has `alg` `PS256` and the `kid` of the PS256 key, and userinfo, introspection and the token endpoint treat it as they treat an RS256 token

### Requirement: Logout tokens use the ID token algorithm
A back-channel logout token SHALL be signed with the receiving client's ID token algorithm.

#### Scenario: ES256 logout token
- **GIVEN** ES256 enabled and client `web` with ID token algorithm `ES256` and a back-channel logout URI
- **WHEN** a browser signed in to `web` logs out
- **THEN** the logout token received has `alg` `ES256` and verifies with the published ES256 key

#### Scenario: Default logout token
- **GIVEN** client `web` with the default algorithms and a back-channel logout URI
- **WHEN** a browser signed in to `web` logs out
- **THEN** the logout token has `alg` `RS256`

### Requirement: Rotation covers every enabled algorithm
Rotating SHALL give every enabled algorithm a new current key and keep its replaced key as the previous one; retiring SHALL remove the previous key of every algorithm that has one, also when RS256 has none. Retiring when no algorithm has one MUST change nothing. The test API answers SHALL keep `current` and `previous` for the RS256 key and add `keys`, mapping each algorithm to its `current` and `previous` key IDs. The admin overview SHALL show the key IDs per algorithm.

#### Scenario: Rotate with three algorithms
- **GIVEN** the test API on and RS256, PS256 and ES256 enabled
- **WHEN** a test posts to `/test/keys/rotate`
- **THEN** the answer's `keys` has a new `current` and the old key as `previous` for each algorithm, `current` and `previous` equal those of RS256, and the JWKS lists six keys, the three current ones first

#### Scenario: Retire with three algorithms
- **GIVEN** a rotation with three algorithms
- **WHEN** a test posts to `/test/keys/retire`
- **THEN** the JWKS holds exactly the three current keys

#### Scenario: Retire after a restart with a configured RS256 key
- **GIVEN** on-disk storage, a configured RS256 `signing.key`, generated PS256 and ES256 keys, a rotation, an access token signed with the previous PS256 key, and a restart
- **WHEN** a test posts to `/test/keys/retire`
- **THEN** the response is 200 without `previous` for any algorithm, the JWKS holds exactly the three current keys, the previous PS256 and ES256 key files are gone, and userinfo answers the token 401 `invalid_token`

#### Scenario: Nothing left to retire
- **GIVEN** three algorithms whose previous keys were retired
- **WHEN** a test posts to `/test/keys/retire` again
- **THEN** the response is 200 and the JWKS holds the same three keys

#### Scenario: Rotation that cannot be saved (algorithms)
- **GIVEN** generated keys on disk for RS256 and ES256 in a data directory that cannot be written
- **WHEN** a test posts to `/test/keys/rotate`
- **THEN** the response is 500 and the JWKS and the signing keys of both algorithms are unchanged

### Requirement: The identity provider verifies the algorithm with the key
Userinfo, introspection, ID token hints and subject tokens SHALL be accepted only when the published key named by `kid` has the token's `alg` and verifies it. Tokens with `alg` `none` or an HMAC algorithm, or whose `alg` differs from that key's, MUST be refused like any invalid token.

#### Scenario: Every algorithm accepted
- **GIVEN** three clients whose access tokens are signed with RS256, PS256 and ES256
- **WHEN** each access token is sent to userinfo and introspection
- **THEN** userinfo answers 200 and introspection `active` `true` for each

#### Scenario: Algorithm that does not match the key
- **GIVEN** the RS256 key published with its `kid`
- **WHEN** userinfo receives a token with that `kid`, `alg` `PS256` and a valid RSA-PSS signature by that key
- **THEN** the response is 401 `invalid_token`

### Requirement: Tokens with wrong algorithms can be issued on purpose
A client with fault `alg_none` SHALL receive ID and access tokens with `alg` `none` and an empty signature; with `alg_hs256`, HS256 tokens whose HMAC key is the PEM of the current RS256 public key; with `wrong_alg`, tokens validly signed by a published key with an `alg` other than the client's. Their claims MUST be correct, and userinfo MUST refuse them.

#### Scenario: Unsigned tokens
- **GIVEN** client `web` with the fault `alg_none`
- **WHEN** tokens are issued to it
- **THEN** each token's header has `alg` `none`, its third part is empty, its claims equal those of a token without the fault, and userinfo answers 401 `invalid_token` to the access token

#### Scenario: Key confusion
- **GIVEN** client `web` with the fault `alg_hs256`
- **WHEN** tokens are issued to it and a verifier computes HMAC-SHA256 with the PEM (`-----BEGIN PUBLIC KEY-----`, 64-character lines, final newline) of the RSA public key from the JWKS as key
- **THEN** each token's header has `alg` `HS256`, the HMAC matches, and userinfo answers 401 `invalid_token`

#### Scenario: Algorithm other than the client's
- **GIVEN** client `web` with the default RS256 and fault `wrong_alg`, and client `ec` with ID token algorithm `ES256` and fault `wrong_alg`
- **WHEN** tokens are issued to each
- **THEN** `web`'s ID token has `alg` `PS256` and verifies with RSA-PSS under the RS256 key its `kid` names, `ec`'s ID token has `alg` `RS256` and verifies with the RS256 key, and userinfo answers 401 to `web`'s access token

#### Scenario: Unknown algorithm fault name
- **WHEN** the configuration sets a client's fault to `alg_hs512`
- **THEN** loading fails naming the fault and the accepted values

### Requirement: SAML keeps signing with the RSA key
SAML assertions, responses, logout messages and metadata SHALL keep using the RS256 key and its certificate with RSA-SHA256, whichever algorithms are enabled for tokens.

#### Scenario: SAML with extra algorithms
- **GIVEN** `signing.algorithms` `["RS256","ES256","PS256"]`
- **WHEN** a service provider reads the metadata and completes SSO
- **THEN** the metadata has one signing `KeyDescriptor` with the RS256 key's certificate, and the assertion's signature uses `rsa-sha256` and verifies with that certificate

#### Scenario: Rotation and SAML
- **GIVEN** RS256 and ES256 enabled
- **WHEN** the keys are rotated
- **THEN** the metadata lists exactly the new and the old RS256 certificates

### Requirement: A rotation publishes both keys and signs with the new one
A rotation SHALL make a newly generated key the signing key of each enabled algorithm, an RSA key of at least 2048 bits for RS256, and keep the key it replaces published as its previous key. The JWKS, and for RS256 the SAML metadata, MUST then list both, the current key first. Tokens, assertions, SAML responses and logout messages MUST be signed with the current key of their algorithm. At most two keys per algorithm SHALL exist: rotating with a previous key present MUST drop that previous key.

#### Scenario: Rotation
- **GIVEN** a server with signing key `K1`
- **WHEN** the keys are rotated and a client then completes the code flow
- **THEN** the JWKS lists a new key `K2` first and `K1` second, with different `kid` values, and the ID token's header carries the `kid` of `K2` and verifies with `K2`

#### Scenario: SAML metadata lists both certificates
- **GIVEN** a server whose keys were rotated
- **WHEN** a service provider reads the metadata and completes SSO
- **THEN** the metadata has two signing `KeyDescriptor` elements, the new certificate first, and the assertion's signature verifies with the new certificate and not with the old one

#### Scenario: Second rotation drops the oldest key
- **GIVEN** keys `K2` (current) and `K1` (previous)
- **WHEN** the keys are rotated again
- **THEN** the JWKS lists exactly a new key `K3` and `K2`, and `K1` is not listed

#### Scenario: Rotation with ES256
- **GIVEN** ES256 enabled with key `E1`, and a client with ID token algorithm `ES256`
- **WHEN** the keys are rotated and the client completes the code flow
- **THEN** the JWKS lists a new ES256 key `E2` and `E1`, and the ID token carries the `kid` of `E2` and verifies with `E2`

### Requirement: Tokens are accepted only while their key is published
Access tokens and ID token hints SHALL be accepted when their `kid` names a published key and the signature verifies with that key. A token whose `kid` names no published key, including a retired key, MUST be refused: userinfo answers 401 `invalid_token` and introspection `active` `false`. A token without a `kid` MUST be accepted only if it verifies with a published key.

#### Scenario: Old token during the overlap
- **GIVEN** an access token signed with `K1`
- **WHEN** the keys are rotated and the token is sent to userinfo and introspection
- **THEN** userinfo answers 200 and introspection `active` `true`

#### Scenario: Token of a retired key
- **GIVEN** an access token signed with `K1`, then a rotation and a retirement
- **WHEN** the token is sent to userinfo and to introspection
- **THEN** userinfo answers 401 `invalid_token` and introspection answers exactly `{"active": false}`

#### Scenario: Foreign key with a published kid
- **GIVEN** keys `K2` and `K1` published
- **WHEN** userinfo receives an access token whose header carries the `kid` of `K1` but which is signed with another RSA key
- **THEN** the response is 401 `invalid_token`

### Requirement: Retiring removes the previous key
Retiring SHALL remove the previous key from the JWKS and the SAML metadata and keep the current key unchanged. Retiring when there is no previous key MUST change nothing and succeed.

#### Scenario: Retire
- **GIVEN** keys `K2` (current) and `K1` (previous)
- **WHEN** the previous key is retired
- **THEN** the JWKS holds only `K2` and the metadata only `K2`'s certificate

#### Scenario: Nothing to retire
- **GIVEN** a single signing key `K1`
- **WHEN** the previous key is retired
- **THEN** the call succeeds and the JWKS still holds only `K1`

### Requirement: The test API rotates and retires keys
With the test API on, `POST /test/keys/rotate` and `POST /test/keys/retire` with the API key SHALL rotate or retire and answer 200 with JSON naming the `current` key ID and, when there is one, the `previous` key ID. Without the test API they MUST be 404; with a missing or wrong key 401 and nothing changed. If the new key state cannot be saved, the answer MUST be 500 and the keys unchanged.

#### Scenario: Rotate through the API
- **GIVEN** the test API on and signing key `K1`
- **WHEN** a test posts to `/test/keys/rotate` with the key
- **THEN** the response is 200 with `current` the `kid` of a new key and `previous` the `kid` of `K1`, matching the JWKS

#### Scenario: Wrong API key
- **GIVEN** the test API on
- **WHEN** a client posts to `/test/keys/rotate` without the key or with another key
- **THEN** the response is 401 and the JWKS is unchanged

#### Scenario: API off
- **GIVEN** no `test_mode.api_key`
- **WHEN** a client posts to `/test/keys/rotate` or `/test/keys/retire`
- **THEN** the response is 404

#### Scenario: Rotation that cannot be saved (rotation)
- **GIVEN** a generated key on disk in a data directory that cannot be written
- **WHEN** a test posts to `/test/keys/rotate`
- **THEN** the response is 500, the JWKS still holds only the old key, and tokens are still signed with it

### Requirement: Administrators rotate and retire keys in the admin UI
The admin overview SHALL show the current and previous key IDs and let an administrator rotate the key and retire the previous key, each confirmed in the modal and posted with the session's CSRF token. A request without a valid CSRF token or from a non-administrator MUST change nothing.

#### Scenario: Rotate in the admin UI
- **GIVEN** an administrator on the admin overview
- **WHEN** they choose "Rotate key" and confirm
- **THEN** the browser returns to the overview with a success message, the card shows a new current key ID and the old one as previous, and the JWKS lists both

#### Scenario: Missing CSRF token
- **WHEN** an administrator's browser posts the rotation without the CSRF token, or a signed-in user who is not an administrator posts it with theirs
- **THEN** the responses are 403 and the JWKS is unchanged

### Requirement: Rotation state persists like the key
With a generated key and on-disk storage, the current and previous keys SHALL survive a restart, the previous key and certificate stored owner-readable next to the current ones. With in-memory storage, or with a configured `signing.key`, rotation SHALL last until the next start, and nothing MUST be written to the data directory. An unusable stored previous key MUST stop startup.

#### Scenario: Restart after rotation on disk
- **GIVEN** on-disk storage with a generated key that was rotated
- **WHEN** the server restarts
- **THEN** the JWKS lists the same two keys in the same order and tokens are signed with the current one

#### Scenario: Configured key after rotation
- **GIVEN** on-disk storage with a configured key and certificate, rotated once
- **WHEN** the server restarts
- **THEN** the JWKS holds only the configured key and no signing file exists in the data directory

#### Scenario: Damaged previous key
- **GIVEN** on-disk storage whose stored previous key file is not a usable RSA key
- **WHEN** the server starts
- **THEN** startup fails naming the file, and the file is unchanged

### Requirement: Unknown key ID fault
A client with the fault `unknown_kid` SHALL receive ID and access tokens validly signed with the current key whose header `kid` names no published key, with every claim correct. The identity provider's own endpoints MUST refuse such an access token like any other invalid token.

#### Scenario: Token with an unknown kid
- **GIVEN** client `web` with the fault `unknown_kid`
- **WHEN** tokens are issued to it
- **THEN** each token's `kid` is in no key of the JWKS, the signature verifies with the current key's public key, and the claims equal those of a token without the fault

#### Scenario: Own endpoints refuse it
- **GIVEN** an access token issued under `unknown_kid`
- **WHEN** it is sent to userinfo
- **THEN** the response is 401 `invalid_token`

### Requirement: Keys rotate on a schedule
With `signing.rotation.every` set, the system SHALL rotate every algorithm's key once that much time has passed since the last rotation (or since startup when there was none), exactly as a manual rotation does, and SHALL retire the previous keys `signing.rotation.keep_previous` after each rotation. Without the setting, keys MUST NOT rotate or retire on their own.

#### Scenario: Scheduled rotation
- **GIVEN** `signing.rotation.every` `24h` and signing key `K1`
- **WHEN** 24 hours pass
- **THEN** the JWKS holds a new current key and `K1` as previous, and new tokens are signed with the new key

#### Scenario: Previous key retired after the grace period
- **GIVEN** `every` `24h` and `keep_previous` `2h`, and a rotation that made `K1` the previous key
- **WHEN** 2 hours pass
- **THEN** `K1` is no longer in the JWKS, and a token signed with it is refused

#### Scenario: Default grace period
- **GIVEN** `every` `24h` without `keep_previous`, `access_token_ttl` `1h` and `id_token_ttl` `3h`
- **WHEN** a scheduled rotation happens and then 2 hours pass, and then another hour
- **THEN** the previous key is still published after 2 hours and retired after 3

#### Scenario: Nothing rotates without the setting
- **GIVEN** no `signing.rotation`
- **WHEN** a year passes
- **THEN** the JWKS still holds only the original key

#### Scenario: Manual rotation restarts the schedule
- **GIVEN** `every` `24h`, and 20 hours after the last rotation an administrator rotates by hand
- **WHEN** 23 more hours pass, and then one more
- **THEN** there is no scheduled rotation after the 23 hours, and there is one after 24

### Requirement: The rotation setting is validated
`signing.rotation` SHALL accept only `every` and `keep_previous`, durations such as `"24h"`. Loading MUST fail, naming the member, when `every` is missing or under one minute, or when `keep_previous` is not positive or longer than `every`.

#### Scenario: Invalid rotation settings
- **GIVEN** configurations with `every` `30s`, with `keep_previous` `48h` and `every` `24h`, with `keep_previous` `0s`, with only `keep_previous`, and with an unknown member `at`
- **WHEN** each is loaded
- **THEN** each fails with an error naming `signing.rotation` and the member

### Requirement: The schedule is shown and kept
The admin overview's signing keys card and the test API's key answers SHALL show when the next rotation is due (`next_rotation`) and, while a previous key is published, when it will be retired (`previous_retires`), as RFC 3339 times in the test API. With generated keys on disk, the last rotation time SHALL be stored with the keys, so a restart keeps the schedule; with configured keys or in-memory storage the schedule SHALL start at startup.

#### Scenario: Shown in the admin UI and the test API
- **GIVEN** `every` `24h`, `keep_previous` `2h`, a rotation at time `T` and the test API on
- **WHEN** an administrator opens the overview and a test posts to `/test/keys/rotate` later
- **THEN** the card names the next rotation (`T` plus 24 hours) and the retirement (`T` plus 2 hours), and the API answer has `next_rotation` and `previous_retires` 24 and 2 hours after its own rotation

#### Scenario: Restart keeps the schedule
- **GIVEN** on-disk storage with generated keys, `every` `24h`, and a rotation at time `T`
- **WHEN** the server restarts at `T` plus 10 hours
- **THEN** the next rotation is still due at `T` plus 24 hours

#### Scenario: A scheduled rotation that cannot be saved
- **GIVEN** generated keys on disk in a data directory that cannot be written, and `every` `24h`
- **WHEN** the rotation is due
- **THEN** the keys are unchanged, an error is logged, and the rotation is tried again a minute later
