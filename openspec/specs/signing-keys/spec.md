# signing-keys Specification

## Purpose
The keys IdPify signs with: the RS256, PS256, ES256, RS384, RS512, ES384 and EdDSA algorithms, HS256 ID tokens keyed with a client's secret, their published key set, and rotating and retiring keys.

## Requirements
### Requirement: Signing algorithms are enabled in the configuration
The system SHALL sign with RS256 always and with each of PS256, ES256, RS384, RS512, ES384, EdDSA and HS256 listed in `signing.algorithms`. Each but HS256 has its own key, generated or configured in `signing.keys`, of the type it needs: RSA of 2048 bits or more, P-256 for ES256, P-384 for ES384, Ed25519 for EdDSA. Any other algorithm name, or a configured key of the wrong type, MUST stop startup naming the setting.

#### Scenario: Extra algorithms enabled
- **GIVEN** `signing.algorithms` `["RS256","ES256","PS256"]`
- **WHEN** the server starts and a client reads `/jwks`
- **THEN** `keys` holds three keys with `alg` `RS256` (`kty` `RSA`), `PS256` (`kty` `RSA`, another modulus) and `ES256` (`kty` `EC`, `crv` `P-256`), each with `use` `sig` and its own `kid`

#### Scenario: Default
- **GIVEN** no `signing.algorithms`
- **WHEN** a client reads `/jwks`
- **THEN** `keys` holds exactly one key, with `alg` `RS256`

#### Scenario: Unknown algorithm
- **WHEN** `signing.algorithms` is `["RS256","HS512"]`, `["ES512"]` or `["Ed25519"]`
- **THEN** startup fails naming `signing.algorithms` and the accepted values `RS256`, `PS256`, `ES256`, `RS384`, `RS512`, `ES384`, `EdDSA`, `HS256`

#### Scenario: Configured keys
- **GIVEN** `signing.algorithms` `["ES256"]` and `signing.keys` `{"ES256": "<path to a P-256 PKCS#8 PEM>"}`
- **WHEN** the server starts twice with in-memory storage
- **THEN** the ES256 key in the JWKS has the same `kid` and coordinates both times, and nothing is written to the data directory for it

#### Scenario: Configured key of the wrong type
- **WHEN** `signing.keys` gives an RSA key for `ES256`, a P-384 key for `ES256`, a P-256 key for `ES384`, an RSA key for `EdDSA`, an Ed25519 key for `RS384`, a 1024-bit RSA key for `PS256`, a missing file, or a key for an algorithm not in `signing.algorithms`
- **THEN** startup fails naming the algorithm and the file

#### Scenario: Generated keys survive a restart
- **GIVEN** on-disk storage with `signing.algorithms` `["ES256","PS256"]`
- **WHEN** the server restarts
- **THEN** the JWKS lists the same three keys, and the new key files are readable only by the owner

#### Scenario: Added algorithms enabled
- **GIVEN** `signing.algorithms` `["RS256","RS384","RS512","ES384","EdDSA"]`
- **WHEN** the server starts and a client reads `/jwks`
- **THEN** `keys` holds five keys in the order `RS256`, `RS384`, `RS512`, `ES384`, `EdDSA`: three with `kty` `RSA` and distinct moduli, one with `kty` `EC`, `crv` `P-384` and 48-byte `x` and `y`, and one with `kty` `OKP`, `crv` `Ed25519` and a 32-byte `x`, each with `use` `sig`, its own `kid` and no private member

#### Scenario: Added algorithms' keys survive a restart
- **GIVEN** on-disk storage with `signing.algorithms` `["ES384","EdDSA","RS512"]`
- **WHEN** the server restarts
- **THEN** the JWKS lists the same four keys, and the key files are readable only by the owner

#### Scenario: Configured keys of the added algorithms
- **GIVEN** `signing.algorithms` `["ES384","EdDSA"]` and `signing.keys` giving a P-384 PKCS#8 PEM for `ES384` and an Ed25519 PKCS#8 PEM for `EdDSA`
- **WHEN** the server starts twice with in-memory storage
- **THEN** both keys in the JWKS have the same `kid` and public values both times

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
Rotating SHALL give every enabled algorithm a new current key and keep the replaced one as a previous key; retiring SHALL remove the previous keys of every algorithm, also when RS256 has none, and MUST change nothing when none has any. Test API answers SHALL give the RS256 key IDs as `current`, `previous` (newest previous) and `older` (the rest, newest first), and `keys` the same per algorithm. The admin overview SHALL show the key IDs per algorithm.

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
Userinfo, introspection, ID token hints and subject tokens SHALL be accepted only when the published key named by `kid` has the token's `alg` and verifies it. Tokens with `alg` `none` or an HMAC algorithm, or whose `alg` differs from that key's, MUST be refused like any invalid token. The one exception is an HS256 ID token hint, as "HS256 ID token hints are verified with the client's secret" allows.

#### Scenario: Every algorithm accepted
- **GIVEN** three clients whose access tokens are signed with RS256, PS256 and ES256
- **WHEN** each access token is sent to userinfo and introspection
- **THEN** userinfo answers 200 and introspection `active` `true` for each

#### Scenario: Algorithm that does not match the key
- **GIVEN** the RS256 key published with its `kid`
- **WHEN** userinfo receives a token with that `kid`, `alg` `PS256` and a valid RSA-PSS signature by that key
- **THEN** the response is 401 `invalid_token`

#### Scenario: HMAC access token refused
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256`
- **WHEN** userinfo or introspection receives `web`'s ID token, or a token with `web`'s claims signed HS256 with `web`'s secret
- **THEN** userinfo answers 401 `invalid_token` and introspection `active` `false`

### Requirement: Tokens with wrong algorithms can be issued on purpose
A client with fault `alg_none` SHALL receive ID and access tokens with `alg` `none` and an empty signature; with `alg_hs256`, HS256 tokens whose HMAC key is the PEM of the current RS256 public key; with `wrong_alg`, tokens validly signed by a published key with an `alg` other than the client's: for RS384 and RS512 clients an RS256 signature by their own key under its `kid`, for ES384 and EdDSA clients what an ES256 client gets. Their claims MUST be correct, and userinfo MUST refuse them.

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

#### Scenario: Wrong algorithm for the added algorithms
- **GIVEN** RS384 and EdDSA enabled, client `r3` with ID and access token algorithm `RS384` and client `ed` with ID token algorithm `EdDSA`, both with fault `wrong_alg`
- **WHEN** tokens are issued to each
- **THEN** `r3`'s ID token has `alg` `RS256`, the `kid` of the RS384 key and an RSA PKCS#1 v1.5 SHA-256 signature by that key, userinfo answers 401 `invalid_token` to `r3`'s access token, and `ed`'s ID token has `alg` `RS256` and verifies with the RS256 key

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
A rotation SHALL make a newly generated key (RSA of at least 2048 bits for RS256) each enabled algorithm's signing key and keep the replaced key published as a previous key. The JWKS, and for RS256 the SAML metadata, MUST list both, the current key first. Tokens, assertions, SAML responses and logout messages MUST be signed with the current key of their algorithm. Each algorithm SHALL keep at most `signing.previous_keys` previous keys (default one); a rotation beyond that MUST drop the oldest.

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
With a generated key and on-disk storage, the current and previous keys SHALL survive a restart, the previous keys and certificates stored owner-readable next to the current ones, with the time each was replaced. With in-memory storage, or with a configured `signing.key`, rotation SHALL last until the next start, and nothing MUST be written to the data directory. An unusable stored previous key MUST stop startup.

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
With `signing.rotation.every` set, the system SHALL rotate every algorithm's key once that much time has passed since the last rotation (or since startup when there was none), exactly as a manual rotation does, and SHALL retire each previous key `signing.rotation.keep_previous` after the rotation that replaced it. Without the setting, keys MUST NOT rotate or retire on their own.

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
`signing.rotation` SHALL accept only `every` and `keep_previous`, durations such as `"24h"`. Loading MUST fail, naming the member, when `every` is missing or under one minute, or when `keep_previous` is not positive or longer than `every` times `signing.previous_keys`.

#### Scenario: Invalid rotation settings
- **GIVEN** configurations with `every` `30s`, with `keep_previous` `48h` and `every` `24h`, with `keep_previous` `73h`, `every` `24h` and `previous_keys` 3, with `keep_previous` `0s`, with only `keep_previous`, and with an unknown member `at`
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

### Requirement: HS256 is enabled without a key
HS256 SHALL have no key of its own: it is keyed per client with the client's secret, adds nothing to the JWKS, writes no key file, and MUST NOT appear in `signing.keys`.

#### Scenario: HS256 enabled publishes no key
- **GIVEN** `signing.algorithms` `["RS256","HS256"]` and on-disk storage
- **WHEN** the server starts and a client reads `/jwks`
- **THEN** `keys` holds exactly the RS256 key, and no key file for HS256 is written to the data directory

#### Scenario: HS256 in signing.keys
- **WHEN** `signing.keys` has an entry for `HS256`
- **THEN** startup fails naming `signing.keys` and saying that HS256 is keyed with each client's secret

### Requirement: Clients may receive HS256 ID tokens keyed with their secret
With HS256 enabled, a client's `id_token_signed_response_alg` SHALL accept `HS256` wherever it is set (configuration file, admin form, test API, registration). The client's ID tokens from every grant and from the implicit and hybrid responses SHALL then be HMAC-SHA256 keyed with the bytes of its `client_secret`, with `alg` `HS256`, `typ` `JWT` and no `kid`. Its back-channel logout tokens SHALL be signed the same way. Its access tokens MUST keep their asymmetric algorithm.

#### Scenario: HS256 ID token in the code flow
- **GIVEN** `signing.algorithms` `["RS256","HS256"]` and confidential client `web` with a 40-character secret and ID token algorithm `HS256`
- **WHEN** `web` completes the code flow
- **THEN** the ID token's header is `alg` `HS256`, `typ` `JWT` without `kid`, its HMAC-SHA256 keyed with the secret matches, its claims (`iss`, `aud`, `nonce`, `at_hash`) are those of an RS256 ID token, and the access token has `alg` `RS256`

#### Scenario: HS256 ID token from the implicit flow
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and the implicit flow allowed
- **WHEN** `web` sends an authorization request with `response_type` `id_token`
- **THEN** the returned ID token has `alg` `HS256` and its HMAC keyed with the secret matches

#### Scenario: HS256 logout token
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and a back-channel logout URI
- **WHEN** a browser signed in to `web` logs out
- **THEN** the logout token received has `alg` `HS256`, `typ` `logout+jwt`, no `kid`, and its HMAC keyed with `web`'s secret matches

#### Scenario: HS256 registered client
- **GIVEN** registration on and HS256 enabled
- **WHEN** an app registers with `id_token_signed_response_alg` `HS256`
- **THEN** the answer is 201 carrying `HS256` and a `client_secret` of at least 32 characters, and the app's ID tokens verify with that secret

#### Scenario: HS256 not enabled
- **GIVEN** only RS256 enabled
- **WHEN** a configured client has `id_token_signed_response_alg` `HS256`, an app registers with it, or an administrator saves a client with it
- **THEN** loading fails naming the client and the setting, registration answers 400 `invalid_client_metadata`, and the form answers 400 naming the enabled algorithms and saves nothing

### Requirement: HS256 needs a client secret of 32 characters
HS256 MUST be refused as an ID token algorithm for a public client, a `private_key_jwt` client, and a configured client whose `client_secret` is shorter than 32 characters. Where IdPify keeps or generates the secret (admin form, registration), a shorter secret SHALL be replaced by a new one, shown as for `client_secret_jwt`. A stored HS256 client without such a secret MUST stop startup naming the client.

#### Scenario: Public client
- **GIVEN** HS256 enabled
- **WHEN** a configured public client, or a `private_key_jwt` client, has ID token algorithm `HS256`
- **THEN** loading fails naming the client and saying that HS256 needs a client secret

#### Scenario: Public client in the admin form
- **GIVEN** HS256 enabled
- **WHEN** an administrator saves a public client with ID token algorithm `HS256`, or a test sends `PATCH /test/clients/{id}` setting it on a public client
- **THEN** the form and the test API answer 400 saying that HS256 needs a client secret, and nothing is saved

#### Scenario: Short secret in the configuration
- **GIVEN** HS256 enabled
- **WHEN** a configured client has a 20-character secret and ID token algorithm `HS256`
- **THEN** loading fails naming the client and the 32-character minimum

#### Scenario: Short secret in the admin form
- **GIVEN** HS256 enabled and a stored confidential client with a 20-character secret
- **WHEN** an administrator saves it with ID token algorithm `HS256`
- **THEN** the client is saved with a new secret of at least 32 characters, which the page shows

#### Scenario: Stored client loses its secret
- **GIVEN** a store holding client `web` with ID token algorithm `HS256` and no secret
- **WHEN** the server starts with HS256 enabled
- **THEN** startup fails naming `web` and saying it needs a client secret of at least 32 characters

### Requirement: HS256 is for ID tokens under providers that offer it
HS256 MUST be refused as an access token algorithm for every client, and as an ID token algorithm under the Entra, Cognito, Okta, Google and Firebase profiles, whose providers do not sign ID tokens with HS256. It SHALL be allowed without a profile and under Auth0. Refusals fail loading, or answer 400 in the form, the test API and registration (`invalid_client_metadata`), naming the reason.

#### Scenario: Access token algorithm
- **GIVEN** HS256 enabled
- **WHEN** a configured client, the admin form or the test API sets `access_token_signed_response_alg` `HS256`
- **THEN** loading fails, and the form and the test API answer 400, each saying that access tokens cannot be HS256, and the form's access token select does not offer it

#### Scenario: Profile without HS256
- **GIVEN** HS256 enabled and the Entra profile
- **WHEN** a configured client has ID token algorithm `HS256`, or an administrator saves one with it
- **THEN** loading fails, or the form answers 400, saying that Entra does not sign ID tokens with HS256

#### Scenario: HS256 under Auth0
- **GIVEN** HS256 enabled and the Auth0 profile
- **WHEN** a confidential client with ID token algorithm `HS256` completes the code flow at `/authorize` and `/oauth/token`
- **THEN** the ID token has `alg` `HS256` and verifies with the client secret

### Requirement: Discovery lists HS256 only when clients can use it
`id_token_signing_alg_values_supported` SHALL include `HS256` exactly when HS256 is enabled and the profile allows it. No other discovery list about the provider's own tokens SHALL include it.

#### Scenario: HS256 in discovery
- **GIVEN** `signing.algorithms` `["RS256","HS256"]`
- **WHEN** a client reads the discovery document
- **THEN** `id_token_signing_alg_values_supported` is `["RS256","HS256"]`

#### Scenario: HS256 not in discovery
- **GIVEN** HS256 not enabled, or enabled under the Okta profile
- **WHEN** a client reads the root discovery document
- **THEN** `id_token_signing_alg_values_supported` does not contain `HS256`

### Requirement: HS256 ID token hints are verified with the client's secret
An ID token hint with `alg` `HS256` SHALL be accepted only when the client it is addressed to (its `aud`, or its `azp` when `aud` is a list) has ID token algorithm `HS256` while HS256 is enabled, and the HMAC verifies with that client's current secret. The token's header MUST NOT decide whether HMAC is tried or with which key.

#### Scenario: HS256 ID token hint at sign-out
- **GIVEN** HS256 enabled, client `web` with ID token algorithm `HS256` and post-logout redirect URI `https://app/out`, and a browser signed in to `web` holding its ID token
- **WHEN** the browser visits `/logout` with that ID token as `id_token_hint`, `post_logout_redirect_uri` `https://app/out` and no `client_id`
- **THEN** the session ends and the browser is redirected to `https://app/out`

#### Scenario: HS256 ID token hint keyed with the public key
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and post-logout redirect URI `https://app/out`
- **WHEN** `/logout` receives, without `client_id`, an `id_token_hint` addressed to `web` with `alg` `HS256` whose HMAC is keyed with the PEM of the RS256 public key, or with another client's secret
- **THEN** the session ends, the browser is not redirected to `https://app/out`, and the page says the post-logout redirect URI is not registered

#### Scenario: HS256 ID token hint at CIBA
- **GIVEN** HS256 and CIBA enabled, client `web` with ID token algorithm `HS256`, and an ID token `web` received for `alice`, now expired
- **WHEN** `web` sends it to `/bc-authorize` as `id_token_hint`
- **THEN** the response is 200 with an `auth_req_id`, and the request names `alice`

#### Scenario: HS256 ID token hint for a client set to RS256
- **GIVEN** HS256 enabled and client `web` with the default RS256 and the fault `alg_hs256_secret`
- **WHEN** an ID token `web` received is sent to `/bc-authorize` by `web` as `id_token_hint`
- **THEN** the response is 400 and no request is created

#### Scenario: HS256 ID token hint after the client changes
- **GIVEN** an ID token issued to client `web` while its ID token algorithm was `HS256`
- **WHEN** `web` is changed to RS256 and the token is sent to `/bc-authorize` by `web` as `id_token_hint`
- **THEN** the response is 400 and no request is created

### Requirement: HS256 keyed with the client secret can be issued on purpose
A client with fault `alg_hs256_secret` SHALL receive ID and access tokens with `alg` `HS256` and no `kid`, HMAC-SHA256 keyed with its `client_secret`, while its configured algorithms stay asymmetric. Their claims MUST be correct; userinfo MUST refuse the access token and IdPify the ID token as a hint. The fault MUST be refused for a client without a secret and for a client whose ID token algorithm is `HS256`.

#### Scenario: Tokens keyed with the client secret
- **GIVEN** confidential client `web` with the default RS256 and the fault `alg_hs256_secret`
- **WHEN** tokens are issued to it
- **THEN** each token's header has `alg` `HS256` and no `kid`, the HMAC keyed with `web`'s secret matches, the claims equal those of a token without the fault, and userinfo answers 401 `invalid_token` to the access token

#### Scenario: Fault set through the test API
- **GIVEN** the test API on and confidential client `web`
- **WHEN** a test sends `PATCH /test/clients/web` with `fault` `alg_hs256_secret` and then completes the code flow
- **THEN** the call answers 204 and the ID token has `alg` `HS256` keyed with `web`'s secret

#### Scenario: Fault without a secret
- **WHEN** the configuration, the admin form or the test API sets `alg_hs256_secret` on a public client or a `private_key_jwt` client
- **THEN** loading fails naming the client and the fault, and the form and the test API answer 400 saying that the fault needs a client secret

#### Scenario: Fault on an HS256 client
- **GIVEN** HS256 enabled
- **WHEN** a client with ID token algorithm `HS256` is given the fault `alg_hs256_secret`
- **THEN** loading fails, or the form and the test API answer 400, saying that the client's ID tokens are already HS256 and to use `wrong_alg` or `alg_hs256` instead

### Requirement: Faults apply to HS256 ID tokens
For a client with ID token algorithm `HS256`, the signature and algorithm faults SHALL break its ID tokens as follows: `bad_signature` gives an HMAC that does not verify; `unknown_kid` an HS256 token with a `kid` that names no key; `wrong_alg` a valid RS256 token by the published RS256 key; `alg_none` and `alg_hs256` as for any client.

#### Scenario: Wrong algorithm for an HS256 client
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and the fault `wrong_alg`
- **WHEN** tokens are issued to it
- **THEN** the ID token has `alg` `RS256` with the RS256 key's `kid` and verifies with that key

#### Scenario: Bad signature on an HS256 ID token
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and the fault `bad_signature`
- **WHEN** tokens are issued to it
- **THEN** the ID token has `alg` `HS256` and its HMAC keyed with the secret does not match

#### Scenario: Unknown key ID on an HS256 ID token
- **GIVEN** HS256 enabled and client `web` with ID token algorithm `HS256` and the fault `unknown_kid`
- **WHEN** tokens are issued to it
- **THEN** the ID token has `alg` `HS256`, a `kid` that is not in the JWKS, and an HMAC keyed with the secret that matches

### Requirement: Token hashes follow the ID token algorithm
`at_hash` and `c_hash` SHALL be the left half of the hash of the access token or code with the hash of the client's ID token algorithm: SHA-256 for RS256, PS256, ES256 and HS256, SHA-384 for RS384 and ES384, SHA-512 for RS512, and SHA-512 for EdDSA (Ed25519). The `wrong_hash` fault MUST still make them not match.

#### Scenario: SHA-384 and SHA-512 hashes
- **GIVEN** RS384, RS512 and EdDSA enabled and clients with ID token algorithms `RS384`, `RS512` and `EdDSA`, each allowed the hybrid response type `code id_token token`
- **WHEN** each completes a hybrid flow
- **THEN** `at_hash` and `c_hash` are the base64url of the left 24 bytes of the SHA-384 hash for the RS384 client and of the left 32 bytes of the SHA-512 hash for the others

#### Scenario: Wrong hash with another algorithm
- **GIVEN** ES384 enabled and a client with ID token algorithm `ES384` and fault `wrong_hash`
- **WHEN** it redeems a code
- **THEN** `at_hash` is 32 base64url characters and does not equal the left half of the SHA-384 hash of the access token

### Requirement: Tokens of the added algorithms verify independently
Tokens signed with RS384, RS512, ES384 and EdDSA SHALL verify with an independent implementation that rebuilds each key from the JWKS: RSA PKCS#1 v1.5 with SHA-384 or SHA-512, ECDSA P-384 with SHA-384 over a 96-byte `r||s`, and Ed25519 over the signing input. IdPify's own endpoints SHALL accept them as they accept RS256 tokens.

#### Scenario: Independent verification of the added algorithms
- **GIVEN** RS384, RS512, ES384 and EdDSA enabled, and ID, access and logout tokens issued to clients using each
- **WHEN** a verifier using Python's `cryptography` rebuilds the keys from the JWKS and checks each token
- **THEN** every signature verifies with the key its `kid` names, and a token whose signature has one bit changed does not

#### Scenario: Added algorithms at userinfo and introspection
- **GIVEN** four clients whose access tokens are signed with RS384, RS512, ES384 and EdDSA
- **WHEN** each access token is sent to userinfo and introspection, and then each with one signature bit changed
- **THEN** userinfo answers 200 and introspection `active` `true` for the first four, and 401 `invalid_token` and `active` `false` for the changed ones

### Requirement: Several previous keys can be kept
`signing.previous_keys` SHALL set how many replaced keys each algorithm keeps published, from 1 (the default) to 5; any other value MUST stop loading, naming the setting. The JWKS SHALL list the current keys first, then each algorithm's previous keys newest first. Retiring MUST remove all previous keys, and a smaller setting at the next start MUST drop the oldest stored keys.

#### Scenario: Three previous keys
- **GIVEN** `signing.previous_keys` 3, ES256 enabled, the test API on and an access token signed with the first RS256 key `K1`
- **WHEN** a test rotates four times
- **THEN** the last answer has `previous` `K4`, `older` `K3` and `K2` for RS256 and the same shape for ES256, the JWKS lists the two current keys then three previous keys of each algorithm, and the token signed with `K1` is refused at userinfo

#### Scenario: Retire all previous keys
- **GIVEN** `signing.previous_keys` 3 and three rotations
- **WHEN** a test posts to `/test/keys/retire`
- **THEN** the JWKS holds only the current keys and the answer has no `previous` and no `older`

#### Scenario: Restart keeps the previous keys
- **GIVEN** on-disk storage with generated keys, `signing.previous_keys` 3 and three rotations
- **WHEN** the server restarts, and then restarts again with `signing.previous_keys` 1
- **THEN** after the first restart the JWKS lists the same keys in the same order; after the second only the current keys and the newest previous key, and the older key files are gone

#### Scenario: Each previous key retires on its own schedule
- **GIVEN** `signing.previous_keys` 2, `every` `24h` and `keep_previous` `36h`
- **WHEN** two scheduled rotations happen 24 hours apart, and 12 more hours pass
- **THEN** after the second rotation two previous keys are published, and 12 hours later only the newest one is

#### Scenario: Invalid number of previous keys
- **WHEN** the configuration sets `signing.previous_keys` to 0 or 6
- **THEN** loading fails naming `signing.previous_keys`

#### Scenario: Admin overview lists them
- **GIVEN** `signing.previous_keys` 3 and two rotations
- **WHEN** an administrator opens the overview
- **THEN** the signing keys card shows both previous key IDs of each algorithm

### Requirement: Every published key is used
With several previous keys, tokens and ID token hints signed with any published key SHALL be accepted, the SAML metadata SHALL list every published RS256 certificate, current first, and SAML logout decryption SHALL try every published RS256 key.

#### Scenario: Older keys still work
- **GIVEN** `signing.previous_keys` 3, an access token signed with `K1`, and an SP's LogoutRequest whose NameID is encrypted to `K1`'s certificate
- **WHEN** the keys are rotated twice, the token is sent to userinfo, the SP reads the metadata and sends the LogoutRequest
- **THEN** userinfo answers 200, the metadata lists three signing certificates with the newest first, and the logout finds the session
