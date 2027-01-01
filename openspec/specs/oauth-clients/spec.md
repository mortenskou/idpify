# oauth-clients Specification

## Purpose
How clients authenticate and send requests beyond the basics: client key sets and private_key_jwt, signed request objects, pushed authorization requests, DPoP-bound tokens, CORS for browser apps and dynamic client registration.

## Requirements

### Requirement: Clients can hold a public key set
A client SHALL be able to hold a JWK set of public keys, given inline as `jwks` in its configuration entry or on the admin client form. Each key MUST be an RSA key of at least 2048 and at most 8192 bits, an EC key on P-256 or P-384, or an OKP key on Ed25519, without private key parts, with `use` absent, `sig`, or `enc` for an RSA key only, and with a `kid` unique in the set when the set has several keys. A set that breaks a rule MUST be refused with an error naming the rule.

#### Scenario: Keys in the configuration
- **GIVEN** a configuration where client `api` has `jwks` with one RSA 2048-bit key and one P-256 key, each with a `kid`
- **WHEN** the server starts
- **THEN** it starts, and an assertion signed with either private key authenticates `api`

#### Scenario: Invalid key set in the configuration
- **GIVEN** a configuration where a client's `jwks` has a key with a private part `d`, a 1024-bit RSA key, a P-521 key, an OKP key on Ed448, an EC key with `use` `enc`, or two keys with the same `kid`
- **WHEN** it is loaded
- **THEN** each fails with an error naming the client and the problem

#### Scenario: Keys set in the admin UI
- **GIVEN** client `web`
- **WHEN** an administrator pastes a valid JWK set into "Public keys" and saves, and then saves a set with a private part
- **THEN** the first save is stored with `msg=saved`, and the second is shown again with status 400 naming the problem and nothing is saved

#### Scenario: Oversize RSA key refused
- **GIVEN** a configuration where client `api` has `jwks` with an RSA key whose modulus has 8200 bits
- **WHEN** it is loaded
- **THEN** it fails with an error naming the client, `jwks` and the 8192-bit limit

#### Scenario: Keys of the added types
- **GIVEN** a configuration where client `api` has `jwks` with a P-384 key `p384` and an Ed25519 key `ed`
- **WHEN** the server starts and `api` authenticates with an ES384 assertion signed by `p384` and an EdDSA assertion signed by `ed`
- **THEN** both succeed, and an OKP key whose `x` is not 32 bytes is refused at loading naming the key

### Requirement: A client can authenticate with its key instead of a secret
A confidential client SHALL be able to use the authentication method `private_key_jwt`, set by `token_endpoint_auth_method` in the configuration or as a client type on the admin form. Such a client MUST have at least one key and no secret, and it MUST NOT be able to authenticate with a secret. Setting the method without keys, with a secret, or on a public client MUST be refused.

#### Scenario: Key client created in the admin UI
- **WHEN** an administrator creates client `api` of type "Private key JWT" with a valid JWK set
- **THEN** the client is stored without a secret, and a client-credentials request with an assertion signed by the matching private key gets 200

#### Scenario: Secret refused for a key client
- **GIVEN** a `private_key_jwt` client `api`
- **WHEN** a token request authenticates as `api` with HTTP Basic and any secret, or with `client_secret` in the body
- **THEN** the response is 401 `invalid_client`

#### Scenario: Invalid method settings
- **GIVEN** a configuration where a `private_key_jwt` client has no `jwks`, or has a `client_secret`, or is public, or where a client has `token_endpoint_auth_method` `tls_client_auth`
- **WHEN** it is loaded
- **THEN** each fails with an error naming the client and `token_endpoint_auth_method`

### Requirement: Registered clients can send keys
With registration enabled, an app SHALL be able to register `jwks` or `jwks_uri`, `token_endpoint_auth_method` `private_key_jwt` and `require_signed_request_object`, and reads of the registration SHALL return them. A `jwks_uri` MUST be an absolute `http` or `https` URL without user info or a fragment. An invalid key set, both `jwks` and `jwks_uri`, an invalid `jwks_uri`, and `private_key_jwt` with neither MUST give 400 `invalid_client_metadata` and create nothing.

#### Scenario: Key client registered
- **GIVEN** registration is enabled
- **WHEN** an app registers with a valid `jwks`, `token_endpoint_auth_method` `private_key_jwt` and `grant_types` `["client_credentials"]`
- **THEN** the answer is 201 with the `jwks` and no `client_secret`, and the app gets a token with an assertion signed by its key

#### Scenario: Key URL registered
- **GIVEN** registration is enabled and an app serving its key set at `http://app.test/jwks`
- **WHEN** the app registers with that `jwks_uri` and `token_endpoint_auth_method` `private_key_jwt`
- **THEN** the answer is 201 with the `jwks_uri`, and the app gets a token with an assertion signed by its key

#### Scenario: Unsupported key metadata
- **GIVEN** registration is enabled
- **WHEN** an app registers with a `jwks` holding a private key, with both `jwks` and `jwks_uri`, with a `jwks_uri` of `ftp://app.test/jwks` or `http://user@app.test/jwks`, or with `private_key_jwt` and neither
- **THEN** each answer is 400 `invalid_client_metadata` and no client is created

### Requirement: A client's signature is checked only with its own keys
The system SHALL verify a JWT from a client only with a key in that client's set whose type matches the header `alg` (RS256, PS256, RS384 and RS512 for RSA, ES256 for P-256, ES384 for P-384, EdDSA for Ed25519) and whose `alg`, when set, equals it, chosen by `kid` when the header has one. It MUST refuse `none`, HMAC and other algorithms, `crit` headers, and keys or key URLs in the header (`jwk`, `jku`, `x5c`, `x5u`).

#### Scenario: Key chosen by kid
- **GIVEN** client `api` with two RSA keys `k1` and `k2`
- **WHEN** it authenticates with an RS256 assertion signed by `k2` with `kid` `k2`, and again signed by `k2` with `kid` `k1`
- **THEN** the first succeeds and the second gets 401 `invalid_client`

#### Scenario: Algorithm confusion
- **GIVEN** client `api` with one RSA key
- **WHEN** it sends an assertion with `alg` `none`, one with `alg` `HS256` keyed with the RSA public key's bytes, one with `alg` `ES256`, and one whose header carries a `jwk` of a key the attacker holds and is signed with it
- **THEN** each gets 401 `invalid_client`

#### Scenario: Signature formats
- **GIVEN** client `api` with one P-256 key and client `rsa` with one RSA key
- **WHEN** `api` sends an ES256 assertion whose signature is the 64-byte `r||s` form, then one whose signature is DER-encoded, and `rsa` sends a PS256 assertion with a salt as long as the hash, then one with a longer salt
- **THEN** the first and third are accepted, and the second and fourth get 401 `invalid_client`

#### Scenario: Added algorithms with their keys
- **GIVEN** client `rsa` with one RSA key, client `p384` with one P-384 key and client `ed` with one Ed25519 key
- **WHEN** `rsa` sends RS384 and RS512 assertions, `p384` an ES384 assertion with a 96-byte `r||s` and `ed` an EdDSA assertion
- **THEN** each succeeds

#### Scenario: Added algorithms with the wrong key
- **GIVEN** client `api` with one P-256 key, client `p384` with one P-384 key and client `ed` with one Ed25519 key
- **WHEN** `api` sends an ES384 assertion, `p384` an ES256 assertion and one whose ES384 signature is DER-encoded, and `ed` an ES256 assertion and an EdDSA assertion signed by another Ed25519 key
- **THEN** each gets 401 `invalid_client`

### Requirement: Clients authenticate with a signed assertion
At the token, introspection and revocation endpoints, a `private_key_jwt` client SHALL authenticate with `client_assertion_type` `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a `client_assertion` JWT whose `iss` and `sub` are its client ID, signed with one of its keys by RS256, PS256, ES256, RS384, RS512, ES384 or EdDSA. Discovery SHALL list `private_key_jwt` and these algorithms, and HS256 for `client_secret_jwt`, in `token_endpoint_auth_signing_alg_values_supported`.

#### Scenario: Assertion at the token endpoint
- **GIVEN** a `private_key_jwt` client `api` with an RSA key and a code issued to it
- **WHEN** it redeems the code with an RS256 assertion and no secret
- **THEN** the response is 200 with tokens

#### Scenario: Assertion at introspection and revocation
- **GIVEN** a `private_key_jwt` client `api` with a P-256 key and a refresh token issued to it
- **WHEN** it introspects and then revokes the refresh token, each time with a fresh ES256 assertion
- **THEN** introspection answers 200 with `active` `true`, revocation answers 200, and the refresh token no longer works

#### Scenario: Assertion signed with another key
- **GIVEN** a `private_key_jwt` client `api`
- **WHEN** it sends an assertion signed with a key that is not in its set
- **THEN** the response is 401 `invalid_client` and a code sent with it is not consumed

#### Scenario: Assertion from a secret client
- **GIVEN** a confidential client `web` with a secret and no `private_key_jwt` method
- **WHEN** it sends a `client_assertion` instead of its secret
- **THEN** the response is 401 `invalid_client`

#### Scenario: Discovery lists the method
- **WHEN** a client reads the discovery document
- **THEN** `token_endpoint_auth_signing_alg_values_supported` is `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA","HS256"]`

### Requirement: The assertion's claims are checked
An assertion MUST have an `aud` that is, or is an array containing, the issuer or the URL of the endpoint receiving it; an `exp` in the future and at most one hour ahead; a `jti`; `iss` equal to `sub`; and, when the request has a `client_id` parameter, `iss` equal to it. An assertion that breaks a rule MUST get 401 `invalid_client`.

#### Scenario: Accepted audiences
- **GIVEN** a `private_key_jwt` client `api`
- **WHEN** it authenticates at `/token` with `aud` equal to the issuer, then with `aud` equal to the token endpoint URL, then with an array holding the token endpoint URL and another value
- **THEN** each request is authenticated

#### Scenario: Rejected claims
- **GIVEN** a `private_key_jwt` client `api`
- **WHEN** it sends assertions with `aud` the userinfo URL, an `exp` in the past, an `exp` two hours ahead, no `jti`, `sub` different from `iss`, or a `client_id` parameter naming another client
- **THEN** each response is 401 `invalid_client`

### Requirement: An assertion is used once
The system MUST refuse an assertion whose `jti` was already used by the same client while that earlier assertion has not expired, whether or not the earlier request succeeded.

#### Scenario: Replayed assertion
- **GIVEN** a `private_key_jwt` client `api` that obtained a token with an assertion
- **WHEN** it sends the same assertion again
- **THEN** the response is 401 `invalid_client`

#### Scenario: New jti accepted
- **GIVEN** a `private_key_jwt` client `api` that obtained a token with an assertion
- **WHEN** it sends a new assertion with a different `jti`
- **THEN** the response is 200

#### Scenario: Same jti from another client
- **GIVEN** `private_key_jwt` clients `api` and `api2`, and `api` used an assertion with `jti` `j1`
- **WHEN** `api2` authenticates with its own assertion with `jti` `j1`
- **THEN** the response is 200

### Requirement: A signed request object replaces the request parameters
The authorization endpoint SHALL accept a `request` parameter holding a JWT signed with one of the client's keys, whose `aud` is or contains the issuer, whose `iss` and `client_id`, when present, equal the outer `client_id`, and whose `exp` and `nbf`, when present, are valid. It SHALL then use only the parameters inside the object. Discovery SHALL list these algorithms in `request_object_signing_alg_values_supported`.

#### Scenario: Request object used
- **GIVEN** client `api` with an RSA key and a registered redirect URI
- **WHEN** a browser sends `/authorize` with only `client_id=api` and a `request` signed by the key holding `response_type=code`, `redirect_uri`, `scope=openid`, `state=in` and `nonce=n1`, and the user signs in
- **THEN** the browser is redirected to that redirect URI with a `code` and `state=in`, and the ID token from the code has `nonce` `n1`

#### Scenario: Outer parameters ignored (request object)
- **GIVEN** client `api` with an RSA key
- **WHEN** a signed-in browser sends a valid `request` holding `state=in` and `scope=openid`, together with outer `state=out` and `scope=openid email`
- **THEN** the response carries `state=in`, and the issued tokens have scope `openid`

#### Scenario: Redirect URI only inside a valid object
- **GIVEN** client `api` with an RSA key and two registered redirect URIs
- **WHEN** a browser sends `/authorize` with only `client_id=api` and a valid `request` holding the second redirect URI, and the user signs in
- **THEN** the browser is redirected to the second redirect URI with a `code`

#### Scenario: Discovery lists the algorithms
- **WHEN** a client reads the discovery document
- **THEN** `request_object_signing_alg_values_supported` is `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]`

### Requirement: A request object that fails is refused
A request object that is malformed or encrypted, unsigned, signed with a key not in the client's set, from a client without keys, for another audience, expired, naming another client, or holding `request` or `request_uri`, MUST make the client receive `invalid_request_object` at the redirect URI given by the outer parameters, without a sign-in page. When the outer parameters give no registered redirect URI, the response MUST be a 400 page.

#### Scenario: Invalid request objects
- **GIVEN** client `api` with an RSA key and one registered redirect URI
- **WHEN** a browser sends a `request` signed with another key, one with `alg` `none`, one with `aud` another issuer, one with an `exp` in the past, one whose `client_id` is `web`, and one holding a `request_uri`
- **THEN** each is redirected to the registered URI with `error=invalid_request_object` and no `code`, and no sign-in page is shown

#### Scenario: Client without keys
- **GIVEN** client `web` with no keys
- **WHEN** a browser sends `/authorize` for `web` with a `request` parameter
- **THEN** the client receives `error=invalid_request_object`

#### Scenario: Redirect URI only inside a failing object
- **GIVEN** client `api` with two registered redirect URIs
- **WHEN** a browser sends `client_id=api` and a `request` signed with another key that holds one of those redirect URIs, and no outer `redirect_uri`
- **THEN** the response is 400 with an "Invalid redirect_uri" page and no `Location` header

### Requirement: A client can require signed request objects
A client SHALL be able to require signed request objects, set by `require_signed_request_object` in the configuration, on the admin form or in registration. An authorization request from such a client without a `request` parameter MUST make the client receive `invalid_request`.

#### Scenario: Required and sent
- **GIVEN** client `api` requiring signed request objects
- **WHEN** a signed-in browser sends a valid `request`
- **THEN** the client receives a `code`

#### Scenario: Required and missing
- **GIVEN** client `api` requiring signed request objects
- **WHEN** a browser sends a plain authorization request for `api` with valid parameters
- **THEN** the client receives `error=invalid_request` and no sign-in page is shown

### Requirement: Clients push authorization requests
`POST /par` SHALL accept the authorization request parameters, or a signed `request` object, from a client authenticated as at the token endpoint, check them as the authorization endpoint would, and answer 201 with a `request_uri` of the form `urn:ietf:params:oauth:request_uri:<random>` and `expires_in` 60. Discovery SHALL list it as `pushed_authorization_request_endpoint`. A client that fails to authenticate MUST get 401 `invalid_client`.

#### Scenario: Request pushed
- **GIVEN** confidential client `web`
- **WHEN** it posts `response_type=code`, its `redirect_uri`, `scope=openid` and `state=p1` to `/par` with its secret
- **THEN** the response is 201 JSON with a `request_uri` starting with `urn:ietf:params:oauth:request_uri:` and `expires_in` 60

#### Scenario: Unauthenticated push
- **WHEN** a request is posted to `/par` for client `web` with a wrong secret, or for an unknown client
- **THEN** the response is 401 `invalid_client` and no `request_uri` is issued

#### Scenario: Discovery lists the endpoint
- **WHEN** a client reads the discovery document
- **THEN** `pushed_authorization_request_endpoint` is `{issuer}/par` and `require_pushed_authorization_requests` is `false`

### Requirement: Invalid pushed requests are refused
A pushed request that the authorization endpoint would refuse, or that carries `request_uri`, MUST get a 400 JSON error and no `request_uri`: `invalid_request` for an unregistered redirect URI, a missing PKCE challenge from a public client or a `request_uri` parameter, `unsupported_response_type` or `unauthorized_client` for a response type, and `invalid_request_object` for a failing request object.

#### Scenario: Invalid pushed parameters
- **GIVEN** confidential client `web` and public client `spa`
- **WHEN** `web` pushes an unregistered `redirect_uri`, `response_type=token`, a `request_uri` parameter, or a `request` signed with an unknown key, and `spa` pushes a code request without `code_challenge`
- **THEN** the answers are 400 `invalid_request`, `unsupported_response_type`, `invalid_request`, `invalid_request_object` and `invalid_request`, each without a `request_uri`

#### Scenario: Request object pushed
- **GIVEN** `private_key_jwt` client `api` with an RSA key
- **WHEN** it pushes a valid signed `request` and authenticates with an assertion whose `aud` is the PAR endpoint URL
- **THEN** the response is 201 with a `request_uri`

### Requirement: A pushed request is used by its request_uri
The authorization endpoint SHALL run a request with `client_id` and a pushed `request_uri` using only the pushed parameters, ignoring other outer parameters, and the result SHALL be what the same request sent directly would give.

#### Scenario: Pushed request completed
- **GIVEN** client `web` pushed a request with `state=p1` and `nonce=n1` and got a `request_uri`
- **WHEN** a browser sends `/authorize?client_id=web&request_uri=…` and the user signs in
- **THEN** the browser is redirected to the pushed redirect URI with a `code` and `state=p1`, and the ID token from the code has `nonce` `n1`

#### Scenario: Outer parameters ignored (PAR)
- **GIVEN** client `web` pushed a request with `state=p1` and `scope=openid`
- **WHEN** a signed-in browser sends its `request_uri` with outer `state=out` and `scope=openid email`
- **THEN** the response carries `state=p1`, and the issued tokens have scope `openid`

### Requirement: A request_uri is single-use, short-lived and bound to its client
A pushed `request_uri` MUST work only once, only within 60 seconds of the push, and only with the `client_id` of the client that pushed it. Otherwise the client MUST receive `invalid_request_uri` at the redirect URI given by the outer parameters, or a 400 page when they give no registered redirect URI, and no sign-in page.

#### Scenario: Used twice
- **GIVEN** client `web`, with one registered redirect URI, pushed a request and the browser used its `request_uri`
- **WHEN** the browser sends the same `request_uri` again
- **THEN** the client receives `error=invalid_request_uri`

#### Scenario: Expired
- **GIVEN** a `request_uri` pushed by `web` more than 60 seconds ago
- **WHEN** a browser sends it
- **THEN** the client receives `error=invalid_request_uri` and no sign-in page is shown

#### Scenario: Another client's request_uri
- **GIVEN** a `request_uri` pushed by `web`
- **WHEN** a browser sends it with `client_id=api`
- **THEN** `api` receives `error=invalid_request_uri`, and the `request_uri` still works for `web`

#### Scenario: Unknown request_uri without a redirect URI
- **GIVEN** a client with two registered redirect URIs
- **WHEN** a browser sends its `client_id` with a `request_uri` that was never issued and no `redirect_uri`
- **THEN** the response is 400 with an "Invalid redirect_uri" page and no `Location` header

### Requirement: A client can require pushed requests
A client SHALL be able to require pushed authorization requests, set by `require_pushed_authorization_requests` in the configuration, on the admin form or in registration. An authorization request from such a client that does not use a pushed `request_uri` MUST make the client receive `invalid_request` without a sign-in page.

#### Scenario: Required and pushed
- **GIVEN** client `web` with `require_pushed_authorization_requests` on
- **WHEN** it pushes a request and a signed-in browser uses the `request_uri`
- **THEN** the client receives a `code`

#### Scenario: Required and not pushed
- **GIVEN** client `web` with `require_pushed_authorization_requests` on
- **WHEN** a browser sends a plain, otherwise valid authorization request for `web`
- **THEN** the client receives `error=invalid_request` and no sign-in page is shown

#### Scenario: Set in the admin UI and registration
- **GIVEN** registration is enabled
- **WHEN** an administrator turns on "Require pushed authorization requests" for `web`, and an app registers with `require_pushed_authorization_requests` `true`
- **THEN** both settings are stored, the registration response returns the value, and plain authorization requests from either client get `invalid_request`

### Requirement: Token requests can carry a DPoP proof
The token endpoint SHALL accept one `DPoP` header holding a JWT with `typ` `dpop+jwt`, `alg` RS256, PS256, ES256, RS384, RS512, ES384 or EdDSA, a public RSA (2048 to 8192 bits), P-256, P-384 or Ed25519 key in `jwk` that fits it, `htm` `POST`, `htu` the URL called, an `iat` within 60 seconds of now and a `jti` not seen before, whose signature verifies with that key. Any other proof MUST get 400 `invalid_dpop_proof` naming the failed rule, and no token.

#### Scenario: Valid proof
- **GIVEN** a P-256 key pair held by client `web`
- **WHEN** `web` redeems a code with a `DPoP` proof signed with ES256 for `POST` and `{issuer}/token`
- **THEN** the response is 200

#### Scenario: Each algorithm
- **GIVEN** proofs signed with RS256 and PS256 by a 2048-bit RSA key and with ES256 by a P-256 key
- **WHEN** each is sent with a client credentials request
- **THEN** each response is 200

#### Scenario: Proof for another request
- **WHEN** a token request carries a proof whose `htm` is `GET`, or whose `htu` is `{issuer}/userinfo`
- **THEN** the response is 400 `invalid_dpop_proof` naming `htm` or `htu`, and a code sent with it can still be redeemed

#### Scenario: Stale or future proof
- **WHEN** a proof's `iat` is 120 seconds in the past or 120 seconds in the future
- **THEN** the response is 400 `invalid_dpop_proof` naming `iat`

#### Scenario: Replayed proof
- **GIVEN** a proof that was accepted once
- **WHEN** the same proof is sent with another token request
- **THEN** the response is 400 `invalid_dpop_proof` saying the `jti` was used

#### Scenario: Malformed or unsafe proofs
- **WHEN** a proof has `typ` `JWT`; `alg` `none` or `HS256`; `alg` RS256 with an EC key; a `jwk` holding a private part `d`; a 1024-bit RSA key; a `jku`, `x5c`, `x5u` or `crit` header; a signature by another key; no `jti`; or two `DPoP` headers are sent
- **THEN** each response is 400 `invalid_dpop_proof` and no token is issued

#### Scenario: Oversize RSA key in a proof
- **WHEN** a token request redeeming a code carries a proof whose `jwk` is an RSA key with an 8200-bit modulus
- **THEN** the response is 400 `invalid_dpop_proof` naming the 8192-bit limit, no token is issued, and the code can still be redeemed

#### Scenario: Proofs with the added algorithms
- **GIVEN** a 2048-bit RSA key, a P-384 key and an Ed25519 key
- **WHEN** proofs signed with RS384 and RS512 by the RSA key, ES384 by the P-384 key and EdDSA by the Ed25519 key are each sent with a client credentials request
- **THEN** each response is 200 with `token_type` `DPoP` and `cnf.jkt` the RFC 7638 thumbprint of the proof's key

#### Scenario: Added algorithm with the wrong key in a proof
- **WHEN** a proof has `alg` ES384 with a P-256 `jwk`, `alg` EdDSA with a P-256 `jwk`, or an OKP `jwk` on Ed448
- **THEN** each response is 400 `invalid_dpop_proof` and no token is issued

### Requirement: A valid proof binds the access token
With a valid proof, the access token SHALL carry `cnf` with `jkt`, the base64url RFC 7638 SHA-256 thumbprint of the proof key, and the response `token_type` SHALL be `DPoP`. This MUST hold for the authorization code, refresh token, client credentials, device code, token exchange and password grants. Without a proof, the response MUST be as it is today, with `token_type` `Bearer` and no `cnf`.

#### Scenario: Bound token
- **GIVEN** a proof key whose RFC 7638 thumbprint, computed independently, is `T`
- **WHEN** a client redeems a code with a valid proof for that key
- **THEN** `token_type` is `DPoP`, the access token has `cnf.jkt` `T`, and the ID token has no `cnf`

#### Scenario: Every grant
- **GIVEN** the password grant, the device flow and token exchange are on
- **WHEN** a valid proof is sent with each of the six grants
- **THEN** every access token carries `cnf.jkt` of the proof key and every response has `token_type` `DPoP`

#### Scenario: No proof
- **WHEN** a client that does not require DPoP redeems a code without a `DPoP` header
- **THEN** `token_type` is `Bearer` and the access token has no `cnf`

### Requirement: Clients can require DPoP
A client SHALL accept `dpop_bound_access_tokens` from the configuration, the admin client form and dynamic registration, and registration SHALL return it. For such a client a token request without a proof MUST get 400 `invalid_dpop_proof`, and an authorization request whose response type returns an access token MUST get `invalid_request` at the redirect URI.

#### Scenario: Set in the configuration
- **GIVEN** client `spa` configured with `dpop_bound_access_tokens` `true`
- **WHEN** an administrator opens the client's page
- **THEN** the "Require DPoP" setting is shown as on

#### Scenario: Set through registration
- **GIVEN** registration is enabled
- **WHEN** an app registers with `dpop_bound_access_tokens` `true`, and another with `dpop_bound_access_tokens` `"yes"`
- **THEN** the first answer is 201 and carries `dpop_bound_access_tokens` `true`, and the second is 400 `invalid_client_metadata`

#### Scenario: Token request without a proof
- **GIVEN** client `spa` requiring DPoP and an authorization code for it
- **WHEN** `spa` redeems the code without a `DPoP` header
- **THEN** the response is 400 `invalid_dpop_proof`, and redeeming the code with a valid proof then succeeds

#### Scenario: Access token from the authorization endpoint
- **GIVEN** client `spa` requiring DPoP and allowed implicit access tokens
- **WHEN** it sends an authorization request with `response_type=code token` and `state=s1`
- **THEN** the browser is redirected to the redirect URI with `error=invalid_request` and `state=s1`, and no token is issued

### Requirement: An authorization code can be bound to a key
An authorization request MAY carry `dpop_jkt`. The code SHALL then be redeemable only with a valid proof whose key has that thumbprint; a proof of another key or no proof MUST get 400 `invalid_grant` and the code MUST then be used up. A `dpop_jkt` that is not 43 base64url characters MUST get `invalid_request` at the redirect URI.

#### Scenario: Matching key
- **GIVEN** an authorization request with `dpop_jkt` the thumbprint of key `K`
- **WHEN** the client redeems the code with a proof signed by `K`
- **THEN** the response is 200 and the access token's `cnf.jkt` equals the `dpop_jkt`

#### Scenario: Other key or no proof
- **GIVEN** a code issued for `dpop_jkt` of key `K`
- **WHEN** the client redeems it with a proof of key `K2`, and with another such code without a proof
- **THEN** both responses are 400 `invalid_grant`, and redeeming either code again with a proof of `K` gets 400 `invalid_grant`

#### Scenario: Malformed dpop_jkt
- **WHEN** an authorization request carries `dpop_jkt=abc` and `state=s1`
- **THEN** the browser is redirected to the redirect URI with `error=invalid_request` and `state=s1`

### Requirement: Pushed requests can bind the code
A pushed authorization request SHALL accept `dpop_jkt`, and a `DPoP` proof on the push (with `htu` the push endpoint) that is valid SHALL bind the code to its key. When both are sent they MUST name the same key, otherwise the push gets 400 `invalid_dpop_proof`.

#### Scenario: Proof on the push
- **GIVEN** a client that pushes an authorization request with a valid `DPoP` proof of key `K`
- **WHEN** the browser uses the returned `request_uri` and the client redeems the code with a proof of `K`, and another such code with a proof of `K2`
- **THEN** the first redemption is 200 and the second is 400 `invalid_grant`

#### Scenario: Proof and dpop_jkt disagree
- **WHEN** a client pushes a request with `dpop_jkt` of key `K2` and a `DPoP` proof of key `K`
- **THEN** the response is 400 `invalid_dpop_proof` and no `request_uri` is issued

### Requirement: Public clients' refresh tokens are bound to the key
A refresh token issued to a public client in a response to a request with a valid proof SHALL be usable only with a valid proof of the same key; any other use MUST get 400 `invalid_grant` and use the token up. Refresh tokens of confidential clients, and those issued without a proof, MUST NOT be bound.

#### Scenario: Public client refreshes with its key
- **GIVEN** public client `spa` holding a refresh token issued with a proof of key `K`
- **WHEN** it refreshes with a new proof of `K`
- **THEN** the response is 200 with `token_type` `DPoP`, and the new refresh token is bound to `K` too

#### Scenario: Public client refreshes with another key or none
- **GIVEN** public client `spa` holding refresh tokens bound to key `K`
- **WHEN** it refreshes one with a proof of key `K2`, and another without a proof
- **THEN** both responses are 400 `invalid_grant`, and neither refresh token works afterwards

#### Scenario: Confidential client is not bound
- **GIVEN** confidential client `web` holding a refresh token issued with a proof of key `K`
- **WHEN** it refreshes without a proof
- **THEN** the response is 200 with `token_type` `Bearer`

### Requirement: Userinfo accepts DPoP-bound tokens with a proof
Userinfo SHALL accept a bound access token in `Authorization: DPoP` with a `DPoP` proof whose `htm` is the request method, `htu` the userinfo URL, `ath` the base64url SHA-256 of the token, and whose key thumbprint equals `cnf.jkt`. A failed proof MUST get 401 with `WWW-Authenticate` scheme `DPoP` and `error="invalid_dpop_proof"`; a bound token sent as `Bearer` MUST get 401 `invalid_token`.

#### Scenario: Bound token with a proof
- **GIVEN** an access token bound to key `K`
- **WHEN** a client requests `GET /userinfo` with `Authorization: DPoP <token>` and a proof of `K` with `htm` `GET`, `htu` `{issuer}/userinfo` and the token's `ath`
- **THEN** the response is 200 with the user's claims

#### Scenario: Wrong ath, key, method or replay
- **GIVEN** an access token bound to key `K`
- **WHEN** it is sent with a proof without `ath`, with the `ath` of another token, signed by key `K2`, with `htm` `POST` on a GET, or with a proof already used
- **THEN** each response is 401 with `WWW-Authenticate` starting `DPoP` and carrying `error="invalid_dpop_proof"`

#### Scenario: Bound token as bearer
- **GIVEN** an access token bound to key `K`
- **WHEN** it is sent as `Authorization: Bearer <token>`, or in a POST body as `access_token`
- **THEN** each response is 401 `invalid_token`

#### Scenario: Unbound token with the DPoP scheme
- **GIVEN** a bearer access token without `cnf`
- **WHEN** it is sent as `Authorization: DPoP <token>` with a valid proof
- **THEN** the response is 401 `invalid_token`

### Requirement: Clients can be made to use server nonces
A client SHALL accept `dpop_nonce` from the configuration and the admin client form. For such a client, the token endpoint and userinfo MUST refuse a proof without a nonce the server issued in the last five minutes with `use_dpop_nonce` (400 at the token endpoint, 401 with the `DPoP` scheme at userinfo) and a fresh `DPoP-Nonce` header, and SHALL send `DPoP-Nonce` on its successful DPoP responses.

#### Scenario: Nonce retry
- **GIVEN** client `web` with `dpop_nonce` on
- **WHEN** it redeems a code with a proof without `nonce`, then with a new proof carrying the `DPoP-Nonce` value it received
- **THEN** the first response is 400 `use_dpop_nonce` with a `DPoP-Nonce` header and the code still works, and the second is 200

#### Scenario: Unknown nonce
- **GIVEN** client `web` with `dpop_nonce` on
- **WHEN** it sends a proof whose `nonce` the server never issued, at the token endpoint and at userinfo
- **THEN** the responses are 400 `use_dpop_nonce` and 401 with `error="use_dpop_nonce"`, each with a `DPoP-Nonce` header

#### Scenario: Nonce not required
- **GIVEN** client `web` without `dpop_nonce`
- **WHEN** it sends a valid proof without `nonce`
- **THEN** the response is 200

### Requirement: Discovery advertises DPoP
The discovery document at the root, and at each profile discovery path whose provider has DPoP (Okta, Auth0), SHALL carry `dpop_signing_alg_values_supported` listing exactly the proof algorithms accepted. A profile discovery document whose provider lacks DPoP MUST NOT carry it.

#### Scenario: Algorithms listed
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** `dpop_signing_alg_values_supported` is `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]`

#### Scenario: Tenant token endpoint
- **GIVEN** Entra tenant ID `T`
- **WHEN** a client reads the tenant discovery and redeems a code at `/T/oauth2/v2.0/token` with a proof whose `htu` is that URL
- **THEN** discovery has no `dpop_signing_alg_values_supported`, and the response is 200 with `token_type` `Bearer` and an access token without `cnf`

#### Scenario: Okta path
- **GIVEN** the Okta profile with default settings
- **WHEN** a client reads `/oauth2/default/.well-known/openid-configuration` and redeems a code at `/oauth2/default/v1/token` with a proof whose `htu` is that URL
- **THEN** discovery lists the same algorithms and the response is 200 with `token_type` `DPoP`

### Requirement: DPoP-bound tokens can be broken on purpose
A client with fault `dpop_wrong_jkt` SHALL receive, for a request with a valid proof, a `DPoP` access token whose `cnf.jkt` is not the proof key's thumbprint; with `dpop_no_cnf`, a `DPoP` access token without `cnf`. Requests without a proof MUST be unaffected, and userinfo MUST refuse both tokens with 401.

#### Scenario: Broken bound tokens
- **GIVEN** client `web` with fault `dpop_wrong_jkt`, and client `web2` with `dpop_no_cnf`
- **WHEN** each redeems a code with a valid proof of key `K`
- **THEN** `web`'s access token has a `cnf.jkt` other than `K`'s thumbprint, `web2`'s has no `cnf`, both responses have `token_type` `DPoP`, and userinfo answers 401 to each sent with a proof of `K`

#### Scenario: No proof, no effect
- **GIVEN** client `web` with fault `dpop_wrong_jkt`
- **WHEN** it redeems a code without a proof
- **THEN** the response is 200 with `token_type` `Bearer` and an access token without `cnf` that userinfo accepts

#### Scenario: Unknown DPoP fault name
- **WHEN** the configuration sets a client's fault to `dpop_wrong_key`
- **THEN** loading fails naming the fault and the accepted values

### Requirement: The test API issues bound tokens
`POST /test/token` SHALL accept an optional `dpop_jkt` and then return a response with `token_type` `DPoP` and an access token whose `cnf.jkt` is that value. A `dpop_jkt` that is not 43 base64url characters MUST get 400.

#### Scenario: Bound test token
- **GIVEN** the test API on
- **WHEN** a test asks for a token for `web` and `alice` with `dpop_jkt` the thumbprint of key `K`
- **THEN** the access token has that `cnf.jkt`, and userinfo accepts it with a proof of `K` and refuses it as bearer

#### Scenario: Malformed test dpop_jkt
- **GIVEN** the test API on
- **WHEN** a test asks for a token with `dpop_jkt` `abc`
- **THEN** the response is 400

### Requirement: Allowed origins of a client
A client's allowed origins SHALL be the origin (scheme, host and port, with the scheme's default port left out and scheme and host in lower case) of each of its registered `http` and `https` redirect URIs, together with each entry of its `allowed_origins` list. Redirect URIs with another scheme MUST contribute no origin. Changes to a client's redirect URIs or allowed origins SHALL apply to the next request.

#### Scenario: Origins from redirect URIs and the extra list
- **GIVEN** public client `spa` with redirect URIs `https://App.test:443/callback` and `com.example.app:/cb`, and `allowed_origins` `["http://localhost:5173"]`
- **WHEN** a code exchange for `spa` is posted to `/token` with `Origin: https://app.test`, and another with `Origin: http://localhost:5173`
- **THEN** both answer 200 with `Access-Control-Allow-Origin` equal to the request's `Origin`

#### Scenario: Removing a redirect URI removes its origin
- **GIVEN** client `spa` whose only redirect URI is `https://app.test/callback`
- **WHEN** an administrator changes it to `https://other.test/callback`, and `spa` then posts to `/introspect` with `Origin: https://app.test`
- **THEN** the response is 200 and has no `Access-Control-Allow-Origin` header

### Requirement: The allowed origins setting is validated
An `allowed_origins` entry MUST be an `http` or `https` origin with a host and no user information, path other than empty or `/`, query or fragment, or `*` for a client with `allow_any_origin` on. Any other value, including `null` and `*` without `allow_any_origin`, MUST be refused: at load with a message naming the client and the value, on the admin form with the form shown again and an error, and at registration with 400 `invalid_client_metadata`.

#### Scenario: Invalid allowed origin in the config file
- **WHEN** the server loads a config file whose client `spa` has `allowed_origins` `["https://app.test/callback"]`, or `["*"]` without `allow_any_origin`
- **THEN** loading fails with a message naming client `spa` and the value; for the path it says that an origin is `scheme://host[:port]` without a path, and for `*` that it needs `allow_any_origin`

#### Scenario: Allowed origins on the admin form
- **GIVEN** an administrator signed in
- **WHEN** they save client `spa` with "Allowed origins" `http://localhost:5173`, and then try to save it with `null`
- **THEN** the first save is stored and a token request for `spa` from `http://localhost:5173` gets that origin in `Access-Control-Allow-Origin`; the second answers 400 with the form and an error naming the value, and the stored list is unchanged

#### Scenario: Allowed origins through dynamic registration
- **GIVEN** registration enabled
- **WHEN** a client registers with `allowed_origins` `["http://localhost:5173"]`, and another registration sends `["ftp://files.test"]`
- **THEN** the first answers 201 with `allowed_origins` `["http://localhost:5173"]` in the response; the second answers 400 `invalid_client_metadata` and creates no client

### Requirement: Clients that allow any origin
A client with `allow_any_origin` on (off by default) SHALL treat every `Origin` except `null` as an allowed origin, echoing the request's origin, never `*`, in `Access-Control-Allow-Origin`. The setting SHALL be settable in the config file, on the admin client form and through dynamic registration, and SHALL change nothing for other clients.

#### Scenario: Any origin for a client that allows it
- **GIVEN** public client `play` with `allow_any_origin` on and redirect URI `https://play.test/cb`, and client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `play` exchanges a code at `/token` with `Origin: https://anything.test`, `play` sends another request with `Origin: null`, and `spa` exchanges a code with `Origin: https://anything.test`
- **THEN** the first answers 200 with `Access-Control-Allow-Origin: https://anything.test` and no `Access-Control-Allow-Credentials`; the second and third answer 400 `invalid_request`

#### Scenario: Allow any origin in the config file, admin form and registration
- **GIVEN** registration enabled and an administrator signed in
- **WHEN** a config file gives client `play` `allow_any_origin: true` and `allowed_origins` `["*"]`, the administrator turns "Allow any origin" on for client `spa`, and a client registers with `allow_any_origin: true`, and another registers with `allowed_origins` `["*"]` alone
- **THEN** the file loads, the admin save is stored, and the first registration answers 201 with `allow_any_origin: true`, so each of the three clients accepts `Origin: https://anything.test` at `/token`; the last registration answers 400 `invalid_client_metadata`

### Requirement: Cross-origin answers for the identified client
The token, userinfo, revocation, introspection, pushed authorization request and device authorization endpoints SHALL, when `Origin` is an allowed origin of the identified client (the authenticated client, or at userinfo the access token's client), add `Access-Control-Allow-Origin` with that origin and `Access-Control-Expose-Headers` naming `WWW-Authenticate` and `DPoP-Nonce`. No answer MAY carry `Access-Control-Allow-Credentials`; the security headers MUST stay.

#### Scenario: Token request from the client's origin
- **GIVEN** public client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `spa` exchanges a code with PKCE at `/token` with `Origin: https://app.test`
- **THEN** the response is 200 with tokens, `Access-Control-Allow-Origin: https://app.test`, `Access-Control-Expose-Headers` containing `WWW-Authenticate` and `DPoP-Nonce`, `Vary` containing `Origin`, no `Access-Control-Allow-Credentials`, and the usual `Content-Security-Policy` and `X-Frame-Options`

#### Scenario: Userinfo follows the access token's client
- **GIVEN** an access token issued to `spa` (redirect URI `https://app.test/callback`)
- **WHEN** it is sent to `/userinfo` as a bearer token with `Origin: https://app.test`, with `Origin: https://web.test`, and an invalid token is sent with `Origin: https://web.test`
- **THEN** the first answers 200 with `Access-Control-Allow-Origin: https://app.test`; the second answers 200 without `Access-Control-Allow-Origin`; the third answers 401 with `WWW-Authenticate`, `Access-Control-Allow-Origin: https://web.test` and `WWW-Authenticate` listed in `Access-Control-Expose-Headers`

#### Scenario: Revocation, introspection, PAR and device authorization
- **GIVEN** the device flow on, and public client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `spa` posts to `/revoke`, `/introspect`, `/par` and `/device_authorization` with `Origin: https://app.test`, and repeats each with `Origin: https://evil.test`
- **THEN** each first request answers as without CORS (200, 200, 201, 200) with `Access-Control-Allow-Origin: https://app.test`, and each repeat answers the same status with no `Access-Control-Allow-Origin`

#### Scenario: Faults still apply
- **GIVEN** client `spa` with fault `bad_signature`
- **WHEN** it exchanges a code at `/token` with `Origin: https://app.test`
- **THEN** the response carries `Access-Control-Allow-Origin: https://app.test` and an ID token whose signature does not verify

### Requirement: The token endpoint refuses origins the client does not allow
A token request whose client authenticated and whose `Origin`, including `null`, is not an allowed origin of that client MUST be refused, for every grant type and before the grant is processed, with 400 `invalid_request` and an `error_description` naming the origin, the client and how to allow it, using up no code, refresh token or device code. A request without `Origin` MUST be processed as before.

#### Scenario: Another client's origin
- **GIVEN** public client `spa` with redirect URI `https://app.test/callback` and client `web` with redirect URI `https://web.test/callback`
- **WHEN** `spa` exchanges a valid code at `/token` with `Origin: https://web.test`, and then exchanges the same code with `Origin: https://app.test`
- **THEN** the first answers 400 `invalid_request` whose `error_description` contains `https://web.test`, `spa` and `allowed_origins`; the second answers 200 with tokens, because the code was not used up

#### Scenario: Every grant is refused, and nothing is used up
- **GIVEN** client `spa` with a refresh token, and confidential client `svc` with redirect URI `https://svc.test/cb`
- **WHEN** `spa` redeems the refresh token with `Origin: https://evil.test`, `svc` asks for `client_credentials` with `Origin: https://evil.test`, and `spa` then redeems the refresh token without `Origin`
- **THEN** the first two answer 400 `invalid_request`; the third answers 200 with tokens

#### Scenario: No Origin header
- **WHEN** a confidential client exchanges a code at `/token` without an `Origin` header
- **THEN** the response is 200 with no `Access-Control-Allow-Origin` header and with `Vary` containing `Origin`

### Requirement: Errors readable by any registered origin
When an endpoint that checks origins identified no client (client authentication failed or was missing, or the access token was invalid), or the token endpoint refused the request's origin, the answer SHALL carry `Access-Control-Allow-Origin` for an `Origin` that is an allowed origin of any client, so the app can read the error, and MUST carry no CORS headers for any other origin.

#### Scenario: Failed client authentication is readable by a registered origin
- **WHEN** a request to `/token` from `Origin: https://web.test` names client `web` with a wrong secret, and another from `Origin: https://evil.test` does the same
- **THEN** both answer 401 `invalid_client`; the first carries `Access-Control-Allow-Origin: https://web.test`, the second no `Access-Control-Allow-Origin`

#### Scenario: A refused origin can read the refusal only if it is registered
- **GIVEN** public client `spa` with redirect URI `https://app.test/callback` and client `web` with redirect URI `https://web.test/callback`
- **WHEN** `spa` exchanges a code at `/token` with `Origin: https://web.test`, and another with `Origin: https://evil.test`, and another with `Origin: null`
- **THEN** all three answer 400 `invalid_request` with `Vary` containing `Origin`; the first carries `Access-Control-Allow-Origin: https://web.test`, the other two no `Access-Control-Allow-Origin`

### Requirement: Other endpoints process other origins without CORS headers
At userinfo, revocation, introspection, pushed authorization requests and device authorization, a request whose `Origin` is not accepted, including `null`, and a request without `Origin`, MUST be processed as without CORS, and the answer MUST carry no `Access-Control-Allow-Origin`. Every answer from an endpoint that checks origins, the token endpoint included, MUST carry `Vary: Origin`.

#### Scenario: Another client's origin at introspection and a null origin at revocation
- **GIVEN** public client `spa` with redirect URI `https://app.test/callback` and client `web` with redirect URI `https://web.test/callback`
- **WHEN** `spa` introspects its access token with `Origin: https://web.test`, and revokes it with `Origin: null`
- **THEN** introspection answers 200 with `active: true`, and revocation answers 200 and the token is revoked; neither has `Access-Control-Allow-Origin`, and both have `Vary` containing `Origin`

### Requirement: Preflight requests
An `OPTIONS` request with `Origin` and `Access-Control-Request-Method` to an endpoint that answers CORS SHALL, without running the endpoint, be answered 204 with `Access-Control-Allow-Origin`, the endpoint's methods, the requested headers and `Vary: Origin`, and no `Access-Control-Allow-Credentials`, when the origin is allowed by any client, or is not `null` and some client allows any origin.

#### Scenario: Preflight from a registered origin
- **GIVEN** client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `OPTIONS /token` carries `Origin: https://app.test`, `Access-Control-Request-Method: POST` and `Access-Control-Request-Headers: content-type, dpop, auth0-client`
- **THEN** the response is 204 with `Access-Control-Allow-Origin: https://app.test`, `POST` in `Access-Control-Allow-Methods`, `content-type`, `dpop` and `auth0-client` in `Access-Control-Allow-Headers`, `Access-Control-Max-Age: 600`, and no `Access-Control-Allow-Credentials`

#### Scenario: Userinfo preflight with a bearer token
- **WHEN** `OPTIONS /userinfo` carries `Origin: https://app.test`, `Access-Control-Request-Method: GET` and `Access-Control-Request-Headers: authorization`
- **THEN** the response is 204 with `Access-Control-Allow-Origin: https://app.test`, `GET` and `POST` in `Access-Control-Allow-Methods` and `authorization` in `Access-Control-Allow-Headers`

#### Scenario: Preflight while a client allows any origin
- **GIVEN** client `play` with `allow_any_origin` on and client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `OPTIONS /token` carries `Origin: https://anything.test` and `Access-Control-Request-Method: POST`, `spa` then exchanges a code with that origin, and `play` is then deleted and the preflight repeated
- **THEN** the preflight answers 204 with `Access-Control-Allow-Origin: https://anything.test`; the exchange answers 400 `invalid_request`; the repeated preflight answers 403 with no `Access-Control-Allow-Origin`

### Requirement: Preflight cache time
Preflight answers SHALL carry `Access-Control-Max-Age` with the server-wide `cors.max_age` setting in whole seconds, 600 when the setting is absent, and no `Access-Control-Max-Age` when it is zero. A value below zero, above 24 hours or not a whole number of seconds MUST fail loading with a message naming `cors.max_age` and the allowed range.

#### Scenario: Configured, disabled and invalid cache times
- **WHEN** the server runs with `cors.max_age` `"1h"` and a preflight for `/token` arrives from a registered origin, then with `"0s"`, and a config file with `"25h"`, `"-1s"` or `"1.5s"` is loaded
- **THEN** the first preflight carries `Access-Control-Max-Age: 3600`, the second none, and each of the other files fails loading with a message naming `cors.max_age` and the range 0 to 24h

### Requirement: Refused preflights
A preflight from an origin that no client allows, for a method the endpoint does not take, or naming a request header that is not a valid HTTP field name MUST be answered 403 with no CORS headers. An `OPTIONS` request without `Origin` or `Access-Control-Request-Method` MUST be answered 405 with an `Allow` header.

#### Scenario: Preflight refused
- **WHEN** `OPTIONS /token` carries `Origin: https://evil.test` and `Access-Control-Request-Method: POST`; another carries `Origin: https://app.test` and `Access-Control-Request-Method: PUT`; another carries `Access-Control-Request-Headers: bad header`
- **THEN** each answers 403 with no `Access-Control-Allow-Origin` header

#### Scenario: OPTIONS that is not a preflight
- **WHEN** `OPTIONS /token` is sent without `Access-Control-Request-Method`
- **THEN** the response is 405 with `Allow` containing `POST` and no `Access-Control-Allow-Origin` header

### Requirement: Public metadata for any origin
Discovery (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`) and the key set SHALL answer every request, from any origin or none, with `Access-Control-Allow-Origin: *`, and their preflights for `GET` from any origin SHALL be answered 204 with `*`. They MUST NOT carry `Access-Control-Allow-Credentials`, and a preflight for another method MUST be answered 403 with no CORS headers.

#### Scenario: Discovery and key set from any origin
- **WHEN** `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server` and `GET /jwks` carry `Origin: https://anything.test`, and `GET /jwks` is sent without `Origin`
- **THEN** each answers 200 with `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`

#### Scenario: Key set preflight for a write method
- **WHEN** `OPTIONS /jwks` carries `Origin: https://anything.test` and `Access-Control-Request-Method: DELETE`
- **THEN** the response is 403 with no `Access-Control-Allow-Origin` header

### Requirement: Pages and other endpoints answer no CORS
Every path other than the endpoints named in this capability and their profile aliases, and the Firebase Identity Toolkit paths (firebase-compatibility), including the authorization, consent, sign-in, logout, device and SAML endpoints, the admin and account UI, dynamic registration and the test API, MUST answer exactly as before, with no CORS headers, whatever the request's `Origin`.

#### Scenario: Pages and back-channel endpoints
- **GIVEN** client `spa` with redirect URI `https://app.test/callback`, registration enabled and a test API key
- **WHEN** `GET /login`, `GET /authorize` for `spa`, `GET /logout`, `GET /saml/metadata`, `POST /register` and `POST /test/token` carry `Origin: https://app.test`
- **THEN** none of the responses has an `Access-Control-Allow-Origin` header, and each has the status it has without `Origin`

#### Scenario: No preflight on a page
- **WHEN** `OPTIONS /login` carries `Origin: https://app.test` and `Access-Control-Request-Method: POST`
- **THEN** the response has no `Access-Control-Allow-Origin` header and its status is the one it has without this change (405)

#### Scenario: Certificate map and pages stay without CORS under the toolkit
- **GIVEN** the Firebase profile with project `demo-idpify` and toolkit client `spa`, whose redirect URI is `https://app.test/callback`
- **WHEN** `GET /robot/v1/metadata/x509/securetoken@system.gserviceaccount.com` and `GET /login` carry `Origin: https://app.test`
- **THEN** neither response has an `Access-Control-Allow-Origin` header

### Requirement: Profile aliases answer CORS as the endpoints they stand for
Every emulation-profile path that serves one of the endpoints named in this capability SHALL answer cross-origin requests and preflights, and refuse origins, exactly as that endpoint does, and every other profile path MUST answer no CORS.

#### Scenario: Entra tenant token and key paths
- **GIVEN** the Entra profile with tenant ID `11111111-2222-3333-4444-555555555555` and public client `spa` with redirect URI `https://app.test/callback`
- **WHEN** `OPTIONS /11111111-2222-3333-4444-555555555555/oauth2/v2.0/token` carries `Origin: https://app.test` and `Access-Control-Request-Method: POST`, `spa` then exchanges a code at that path with the same `Origin`, and `GET /common/discovery/v2.0/keys` and `GET /common/v2.0/.well-known/openid-configuration` carry `Origin: https://anything.test`
- **THEN** the preflight answers 204 and the exchange 200, both with `Access-Control-Allow-Origin: https://app.test`; the key set and discovery answer 200 with `Access-Control-Allow-Origin: *`

#### Scenario: Unknown origin and pages under the profile
- **GIVEN** the Entra profile
- **WHEN** an exchange for `spa` at `/common/oauth2/v2.0/token` carries `Origin: https://evil.test`, and `GET /common/oauth2/v2.0/authorize` and `GET /common/oauth2/v2.0/logout` carry `Origin: https://app.test`
- **THEN** the exchange answers 400 `invalid_request`, and none of the responses has an `Access-Control-Allow-Origin` header

### Requirement: Registration is off unless enabled
The system SHALL serve the registration endpoints only when `registration.enabled` is true; otherwise `/register` MUST be 404 and discovery MUST NOT list `registration_endpoint`. When `registration.initial_access_token` is set, it MUST be at least 16 characters, and registering MUST require it as a bearer token, answering 401 otherwise.

#### Scenario: Registration off
- **GIVEN** registration is not enabled
- **WHEN** a client posts valid metadata to `/register` and reads the discovery document
- **THEN** the registration is 404 and the discovery document has no `registration_endpoint`

#### Scenario: Registration advertised
- **GIVEN** registration is enabled
- **WHEN** a client reads the discovery document
- **THEN** `registration_endpoint` is `{issuer}/register`

#### Scenario: Initial access token required
- **GIVEN** registration is enabled with an initial access token
- **WHEN** a client registers without a token, with a wrong token, and with the right token
- **THEN** the first two answers are 401 and create nothing, and the third is 201

#### Scenario: Short initial access token
- **GIVEN** a configuration with a 15-character `registration.initial_access_token`
- **WHEN** it is loaded
- **THEN** loading fails with an error naming `registration.initial_access_token`

### Requirement: Registering a client
`POST /register` with valid JSON metadata SHALL create a client and answer 201 with its `client_id`, a `client_secret` unless `token_endpoint_auth_method` is `none`, `client_secret_expires_at` 0, a `registration_access_token`, a `registration_client_uri` and the accepted metadata. Invalid redirect URIs MUST give 400 `invalid_redirect_uri`, other invalid metadata 400 `invalid_client_metadata`, and unknown fields MUST be ignored.

#### Scenario: Confidential client registered
- **GIVEN** registration is enabled
- **WHEN** an app registers `{"client_name":"Demo","redirect_uris":["http://app.test/cb"],"grant_types":["authorization_code","refresh_token"],"logo_uri":"http://app.test/l.png"}`
- **THEN** the answer is 201 with a new `client_id`, a `client_secret`, `token_endpoint_auth_method` `client_secret_basic`, no `logo_uri`, and the app can complete a code flow and refresh with those credentials

#### Scenario: Public client registered
- **GIVEN** registration is enabled
- **WHEN** an app registers with `token_endpoint_auth_method` `none`
- **THEN** the answer has no `client_secret`, and an authorization request from that client without PKCE is refused

#### Scenario: Invalid metadata
- **GIVEN** registration is enabled
- **WHEN** an app registers with no `redirect_uris`, a relative redirect URI, or a redirect URI with a fragment; or with `response_types` `["token"]`, an unknown `token_endpoint_auth_method`, `client_credentials` for a public client, or a body that is not a JSON object
- **THEN** the first three answer 400 `invalid_redirect_uri`, the others 400 `invalid_client_metadata`, and no client is created

### Requirement: Managing a registration
With its registration access token, the registering app SHALL be able to read its registration with `GET`, replace its metadata with `PUT` (keeping `client_id` and secret) and delete it with `DELETE` at its `registration_client_uri`. A missing or wrong token, or a client that did not register itself, MUST give 401 and change nothing.

#### Scenario: Read, update and delete
- **GIVEN** a registered client and its registration access token
- **WHEN** the app reads the registration, replaces its redirect URIs with `["http://app.test/new"]`, then deletes it
- **THEN** the read is 200 with the metadata and no secret change, the update is 200 with the new redirect URI and the same `client_id` and secret, the delete is 204, and an authorization request for the client is refused afterwards

#### Scenario: Wrong token or configured client
- **GIVEN** a registered client and the configured client `web`
- **WHEN** an app sends `GET`, `PUT` or `DELETE` for the registered client without a token or with the token of another registration, or for `web` with any registration token
- **THEN** each answer is 401 and both clients are unchanged

#### Scenario: Invalid update
- **GIVEN** a registered client and its registration access token
- **WHEN** the app sends a `PUT` with a relative redirect URI
- **THEN** the answer is 400 `invalid_redirect_uri` and the stored registration is unchanged

### Requirement: Registered clients in the admin UI and on reset
The admin client list and client page SHALL mark registered clients as registered, and administrators SHALL be able to edit, rotate and delete them like other clients. A reset through the test API MUST remove registered clients.

#### Scenario: Marked in the admin UI
- **GIVEN** a registered client
- **WHEN** an administrator opens the client list and the client's page
- **THEN** both show the client as registered, and the configured client `web` is not marked

#### Scenario: Removed by reset
- **GIVEN** the test API on and a registered client
- **WHEN** the test API resets
- **THEN** an authorization request for the registered client is refused

### Requirement: A registration update changes only the registration's metadata
A `PUT` to a registration SHALL change only the metadata a registration may set, on the client as it is stored when the update is written, and MUST leave every other setting as it is then, including changes an administrator saved while the request was being received. A registration that was deleted, or whose access token changed, while the request was received MUST NOT be written.

#### Scenario: Administrator's change during a slow update
- **GIVEN** a registered client and its registration access token
- **WHEN** the app starts a `PUT` with new redirect URIs, an administrator sets the client's MFA policy to `required` and allows token exchange before the body has arrived, and the body then arrives
- **THEN** the answer is 200 with the new redirect URIs, and the stored client has the new redirect URIs, MFA policy `required` and token exchange allowed

#### Scenario: Client deleted during a slow update
- **GIVEN** a registered client and its registration access token
- **WHEN** the app starts a `PUT`, the client is deleted before the body has arrived, and the body then arrives
- **THEN** the answer is 401 and the client does not exist

### Requirement: A client can sign assertions with its secret
A confidential client SHALL be able to use `client_secret_jwt` (configuration, admin form or registration): it authenticates like a `private_key_jwt` client, with the same claim and replay rules, but signs the `client_assertion` with HS256 keyed by its client secret. Its secret MUST be at least 32 characters. It MUST NOT be able to send the secret itself, and any other algorithm or a header naming a key MUST get 401 `invalid_client`.

#### Scenario: Secret-signed assertion accepted
- **GIVEN** a `client_secret_jwt` client `hs` and a code issued to it
- **WHEN** it redeems the code with an HS256 assertion keyed with its secret
- **THEN** the response is 200 with tokens

#### Scenario: Wrong secret
- **GIVEN** a `client_secret_jwt` client `hs` and a code issued to it
- **WHEN** it sends an HS256 assertion keyed with another secret
- **THEN** the response is 401 `invalid_client` and the code is not consumed

#### Scenario: Claim and replay rules apply
- **GIVEN** a `client_secret_jwt` client `hs` that obtained a token with an assertion
- **WHEN** it sends that assertion again, then an assertion with an `exp` in the past, then one with `aud` the userinfo URL
- **THEN** each response is 401 `invalid_client`

#### Scenario: Other algorithms refused
- **GIVEN** a `client_secret_jwt` client `hs`
- **WHEN** it sends assertions with `alg` `none`, `HS384` and `RS256`
- **THEN** each response is 401 `invalid_client`

#### Scenario: The secret itself refused
- **GIVEN** a `client_secret_jwt` client `hs`
- **WHEN** a token request authenticates as `hs` with HTTP Basic and its secret, or with `client_secret` in the body
- **THEN** the response is 401 `invalid_client`

#### Scenario: HS256 assertion from a secret client
- **GIVEN** a confidential client `web` with the default method
- **WHEN** it sends an HS256 assertion keyed with its secret
- **THEN** the response is 401 `invalid_client`

#### Scenario: Secret too short
- **GIVEN** a configuration with a `client_secret_jwt` client whose secret has 31 characters, and one with no secret
- **WHEN** each is loaded
- **THEN** loading fails naming the client, `client_secret_jwt` and the 32-character minimum

#### Scenario: Created in the admin UI
- **WHEN** an administrator creates client `hs` of type "Client secret JWT"
- **THEN** it is stored with a generated secret of at least 32 characters and the method `client_secret_jwt`, and a client-credentials request with an HS256 assertion keyed with that secret gets 200

#### Scenario: Registered with the method
- **GIVEN** dynamic registration is on
- **WHEN** a client registers with `token_endpoint_auth_method` `client_secret_jwt`
- **THEN** the answer is 201 with a `client_secret` of at least 32 characters and `token_endpoint_auth_method` `client_secret_jwt`, and the client can authenticate with an HS256 assertion

#### Scenario: Independent vectors
- **GIVEN** HS256 assertions made with Python's `cryptography` HMAC, valid and with the known pitfalls
- **WHEN** they are verified with the client's secret
- **THEN** exactly the valid ones are accepted

### Requirement: Clients can name a key set URL
A client SHALL be able to have a `jwks_uri` instead of `jwks`, in the configuration file and on the admin form. Its keys SHALL be used wherever a client's keys are (assertions, request objects). A client with both, or with a `jwks_uri` that is not an absolute `http` or `https` URL without user info or a fragment, MUST be refused: loading fails naming the client, and the admin form shows an error and saves nothing.

#### Scenario: Assertion verified with keys from the URL
- **GIVEN** a `private_key_jwt` client with `jwks_uri` pointing at a server that serves its public key
- **WHEN** it requests a token with an assertion signed by that key
- **THEN** it gets the token

#### Scenario: Both or a bad URL
- **GIVEN** a configuration with a client that has both `jwks` and `jwks_uri`, and one whose `jwks_uri` is `file:///etc/keys`
- **WHEN** each is loaded, and the same is entered on the admin form
- **THEN** loading fails naming the client and `jwks_uri`, and the form shows an error and saves nothing

### Requirement: Key sets are fetched safely and cached
The system SHALL fetch a client's key set with a GET only when it needs the keys, without following redirects, with a timeout of 5 seconds and reading at most 64 KiB, and SHALL accept it only with status 200 and a body that passes the rules for inline keys. Fetched keys SHALL be reused for 5 minutes. When a JWT names a `kid` the cached set lacks, or no cached key verifies it, the system SHALL fetch again, at most once every 10 seconds per client, and use the new set.

#### Scenario: Cached
- **GIVEN** a client whose key set was fetched for an assertion
- **WHEN** it sends another assertion a minute later
- **THEN** the key set is not fetched again

#### Scenario: The app rotates its key
- **GIVEN** a client whose key set was fetched, and the app then serving a set with a new key `k2` instead of the old one
- **WHEN** it sends an assertion signed with `k2`
- **THEN** the key set is fetched again and the assertion is accepted

#### Scenario: Refetches are limited
- **GIVEN** a client whose key set was fetched just now
- **WHEN** it sends three assertions with an unknown `kid` within 10 seconds
- **THEN** the key set is fetched once more at most, and the assertions are refused

#### Scenario: Unusable answers
- **GIVEN** a client whose key URL answers with a redirect, a 500, a body over 64 KiB, a set holding a private key, or nothing within the timeout
- **WHEN** it sends an assertion
- **THEN** each assertion is refused with `invalid_client`

### Requirement: A failed fetch reveals nothing to the caller
When a client's key set cannot be fetched or used, the caller SHALL get one description that names no cause; the cause SHALL be logged and shown on the client's admin page with the time of the fetch. The admin page SHALL also show when a successful fetch happened and how many keys it gave.

#### Scenario: One message for every cause
- **GIVEN** clients whose key URLs answer 404, answer 500, refuse the connection, and answer with something that is not JSON
- **WHEN** each sends an assertion
- **THEN** each answer is 401 `invalid_client` with the same `error_description`, and none mentions the status, the connection or the body

#### Scenario: The cause on the admin page
- **GIVEN** a client whose key URL answered 500 to the last fetch
- **WHEN** an administrator opens the client
- **THEN** the page shows the time of that fetch and that the answer was status 500

### Requirement: Reset forgets fetched keys
`/test/reset` SHALL clear the fetched key sets, so the next use fetches again.

#### Scenario: Reset
- **GIVEN** a client whose key set was fetched
- **WHEN** a test calls `/test/reset` and the client sends an assertion
- **THEN** the key set is fetched again

### Requirement: Allowed origins with a subdomain wildcard
An `allowed_origins` entry MAY have one `*` in its leftmost host label, with other host characters before or after it, followed by at least two more labels; it SHALL allow every origin with the same scheme and port whose leftmost label fits, as one non-empty label of letters, digits and hyphens. It MUST NOT match an origin with more labels, the domain itself, another scheme or another port. Such entries apply to CORS and to a web message's target origin.

#### Scenario: Wildcard origin matches one label
- **GIVEN** client `spa` with `allowed_origins` `["https://*.preview.test"]`
- **WHEN** token requests for `spa` come from `https://pr-1.preview.test`, `https://a.b.preview.test`, `https://preview.test`, `http://pr-1.preview.test` and `https://pr-1.preview.test:8443`
- **THEN** only the first answer has `Access-Control-Allow-Origin`

#### Scenario: Wildcard web message origin
- **GIVEN** the Auth0 profile and client `spa` with redirect URI `https://pr-1.preview.test/cb` and `allowed_origins` `["https://*.preview.test"]`
- **WHEN** a signed-in browser makes an authorization request with `response_mode=web_message` and that redirect URI
- **THEN** the answer is the web message page with target origin `https://pr-1.preview.test`

### Requirement: Wildcard origins are validated
An `allowed_origins` entry with more than one `*`, a `*` outside the leftmost host label, fewer than two labels after that label, or on an IP address MUST be refused like other invalid entries.

#### Scenario: Invalid wildcard origins
- **WHEN** the server loads a config file whose client `spa` has one of `https://*.test`, `https://a.*.preview.test`, `https://*.*.preview.test` or `https://*.0.0.1` in `allowed_origins`
- **THEN** loading fails with a message naming client `spa` and the value

### Requirement: Encryption keys never verify signatures
A key with `use` `enc` in a client's key set SHALL be used only to encrypt to the client and MUST never verify an assertion, a request object or any other signature of the client.

#### Scenario: Encryption key refused for an assertion
- **GIVEN** client `api` whose `jwks` holds an RSA key `s1` with `use` `sig` and an RSA key `e1` with `use` `enc`
- **WHEN** `api` sends an assertion signed with `e1`'s private key with `kid` `e1`, and one without a `kid`, and one signed with `s1`
- **THEN** the first two are refused with `invalid_client` and the third authenticates

### Requirement: Clients register request URIs
A client SHALL be able to register request URIs (`request_uris`): in the configuration, on the admin form, through the test API and in dynamic registration, whose response returns them. Each MUST be an absolute `http` or `https` URL without user info; a fragment is allowed. Any other value MUST be refused: at startup, on the form, with 400 at the test API and with 400 `invalid_client_metadata` in registration.

#### Scenario: Registered in each place
- **GIVEN** registration is enabled
- **WHEN** an administrator saves client `api` with request URI `https://app.test/req.jwt`, and an app registers with `request_uris` `["https://app.test/r#abc"]`
- **THEN** both are stored, and the registration response has `request_uris` `["https://app.test/r#abc"]`

#### Scenario: Invalid request URIs refused
- **WHEN** a configuration file names request URI `ftp://app.test/r`, and an app registers with `request_uris` `["https://user@app.test/r"]`
- **THEN** startup stops with an error naming the client, and registration answers 400 `invalid_client_metadata`

### Requirement: A registered request_uri is fetched
At IdPify's own authorization endpoint, a `request_uri` that equals one of the client's registered request URIs SHALL be fetched with GET, without its fragment, at every use. The answer's body SHALL be treated as a request object passed by value: verified, its parameters used alone, its redirect URI used when the outer parameters give none that is registered, and counted as a signed request object for a client that requires one.

#### Scenario: Request object by reference
- **GIVEN** client `api` with an RSA key and request URI `{app}/req.jwt`, where the app serves a request object signed by the key holding `response_type=code`, its redirect URI, `scope=openid` and `state=in`
- **WHEN** a signed-in browser sends `/authorize?client_id=api&request_uri={app}/req.jwt&state=out`
- **THEN** the browser is redirected with a `code` and `state=in`, and the app received one GET for `/req.jwt`

#### Scenario: Fragment not fetched
- **GIVEN** client `api` with request URI `{app}/req.jwt#v1`
- **WHEN** a signed-in browser sends that `request_uri`
- **THEN** the app receives a GET for `/req.jwt`, and the client receives a `code`

#### Scenario: Redirect URI only inside a fetched object
- **GIVEN** client `api` with two registered redirect URIs and a registered request URI whose object holds the second one
- **WHEN** a signed-in browser sends only `client_id=api` and that `request_uri`
- **THEN** the browser is redirected to the second redirect URI with a `code`

#### Scenario: Required signed object by reference
- **GIVEN** client `api` requiring signed request objects, with a registered request URI serving a valid object
- **WHEN** a signed-in browser sends that `request_uri`
- **THEN** the client receives a `code`

### Requirement: An unregistered request_uri is not fetched
A `request_uri` that the pushed authorization request endpoint did not issue and the client did not register MUST make the client receive `invalid_request_uri`, without a sign-in page, and MUST NOT be fetched.

#### Scenario: Unregistered request_uri
- **GIVEN** client `api` with request URI `{app}/req.jwt`
- **WHEN** a browser sends `request_uri` `{app}/other.jwt`
- **THEN** the client receives `error=invalid_request_uri` and the app receives no request

### Requirement: A failed fetch is refused
A registered `request_uri` whose fetch fails (a redirect, a status other than 200, an answer over 64 KiB, or no answer within the outbound timeout) MUST make the client receive `invalid_request_uri`, with one description for every failure and the reason in the log only. A fetched object that fails verification MUST make the client receive `invalid_request_object`. Neither shows a sign-in page.

#### Scenario: Fetch failures
- **GIVEN** client `api` with registered request URIs whose answers are a redirect, a 500, a body over 64 KiB and no answer within the outbound timeout
- **WHEN** a browser sends each of them
- **THEN** each time the client receives `error=invalid_request_uri` with the same description, and no sign-in page is shown

#### Scenario: Fetched object refused
- **GIVEN** client `api` with a registered request URI serving an object signed with another key
- **WHEN** a browser sends that `request_uri`
- **THEN** the client receives `error=invalid_request_object`

### Requirement: Provider paths take only pushed request URIs
At a profile's authorization paths, a `request_uri` that the pushed authorization request endpoint did not issue MUST be refused with `invalid_request_uri` and not fetched, registered or not, as the emulated providers do not fetch request objects. Their discovery documents SHALL keep `request_uri_parameter_supported` `false` and omit `require_request_uri_registration`.

#### Scenario: Registered request_uri at a provider path
- **GIVEN** the Entra profile with tenant `T`, and client `api` with a registered request URI
- **WHEN** a browser sends it to `/T/oauth2/v2.0/authorize`
- **THEN** the client receives `error=invalid_request_uri` and the app receives no request

#### Scenario: Provider discovery unchanged
- **GIVEN** the Entra profile with tenant `T`, and then the Google profile
- **WHEN** a client reads `/T/v2.0/.well-known/openid-configuration`, and under Google the root discovery document
- **THEN** each has `request_uri_parameter_supported` `false` and no `require_request_uri_registration`

### Requirement: Trusted software statement issuers
The configuration SHALL name the issuers whose software statements registration trusts, as `registration.software_statements.issuers`, each an `issuer` string and a `jwks` key set read like a client's keys, and MAY require a statement for every registration (`registration.software_statements.required`). An empty or repeated issuer, an unusable key set, or `required` without issuers MUST stop startup with an error naming the setting.

#### Scenario: Invalid issuer settings
- **WHEN** a configuration names two issuers `https://dir.test`, or an issuer with an empty key set, or sets `required` with no issuers
- **THEN** startup stops with an error naming `registration.software_statements`

### Requirement: A trusted software statement registers its metadata
A registration or update SHALL accept a `software_statement` that is a JWT signed with a key of the trusted issuer its `iss` names (the client JWT rules), with valid `exp` and `nbf` when present. Its claims, but the JWT ones (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), SHALL replace the request's members of the same names, then be checked as metadata. Responses and reads SHALL return the statement unchanged, and `software_id` and `software_version` when given.

#### Scenario: Statement accepted
- **GIVEN** registration is enabled and trusts issuer `https://dir.test` with an RSA key
- **WHEN** an app registers with `client_name` `Body` and redirect URI `http://a.test/cb`, and a statement signed by that key holding `iss` `https://dir.test`, `software_id` `app-1`, `client_name` `Directory app` and `redirect_uris` `["http://b.test/cb"]`
- **THEN** the response is 201 with `client_name` `Directory app`, `redirect_uris` `["http://b.test/cb"]`, `software_id` `app-1` and the statement unchanged in `software_statement`, and a read of the registration returns the same

#### Scenario: Statement metadata checked
- **GIVEN** registration trusts issuer `https://dir.test`
- **WHEN** an app registers with a valid statement whose `redirect_uris` holds a URI with a fragment
- **THEN** the response is 400 `invalid_redirect_uri` and no client is stored

#### Scenario: Statement in an update
- **GIVEN** a client registered without a statement, and registration trusting issuer `https://dir.test`
- **WHEN** the client updates its registration with a valid statement holding `client_name` `Renamed`
- **THEN** the response is 200 with `client_name` `Renamed` and the statement in `software_statement`

### Requirement: Untrusted or invalid software statements are refused
A registration or update with a `software_statement` that is not a JWT signed by a key of its issuer, has no `iss`, has expired or is not valid yet MUST get 400 `invalid_software_statement`. A statement whose `iss` is not a trusted issuer, or any statement when no issuer is trusted, MUST get 400 `unapproved_software_statement`. With `required`, a registration or update without a statement MUST get 400 `invalid_software_statement`. No client is stored or changed.

#### Scenario: Invalid statements
- **GIVEN** registration trusts issuer `https://dir.test` with an RSA key
- **WHEN** apps register with statements signed by another key, with `alg` `none`, without `iss`, with an `exp` in the past, and with `iss` `https://other.test`
- **THEN** the answers are 400 `invalid_software_statement` four times and `unapproved_software_statement` once, and no client is stored

#### Scenario: No trusted issuers
- **GIVEN** registration is enabled without software statement issuers
- **WHEN** an app registers with a software statement
- **THEN** the response is 400 `unapproved_software_statement`

#### Scenario: Statement required
- **GIVEN** registration trusts issuer `https://dir.test` and requires statements
- **WHEN** an app registers without a statement, and then with a valid one
- **THEN** the first answer is 400 `invalid_software_statement` and the second 201

### Requirement: Clients authenticate with a CA-issued certificate
A `tls_client_auth` client SHALL be authenticated by the request's TLS certificate and its `client_id` parameter when the certificate chains to a CA of `tls.client_ca`, is valid at the server's time, and matches the registered subject, at every endpoint that authenticates clients. Otherwise (no certificate, untrusted chain, expired, another subject, or a secret sent too) it MUST get 401 `invalid_client` naming the rule.

#### Scenario: Certificate from the trusted CA
- **GIVEN** the server asking for client certificates with CA `CA1`, and client `svc` with `tls_client_auth` and `tls_client_auth_subject_dn` `CN=svc,O=Example`
- **WHEN** `svc` sends a client credentials request with `client_id` `svc` over a connection with a certificate issued by `CA1` for `CN=svc,O=Example`
- **THEN** the answer is 200 with an access token for `svc`

#### Scenario: Certificate from another CA
- **GIVEN** client `svc` as above
- **WHEN** it presents a certificate for `CN=svc,O=Example` issued by another CA
- **THEN** the answer is 401 `invalid_client`

#### Scenario: Certificate for another subject
- **GIVEN** client `svc` as above
- **WHEN** it presents a certificate issued by `CA1` for `CN=other,O=Example`
- **THEN** the answer is 401 `invalid_client` naming the expected subject

#### Scenario: No certificate presented
- **GIVEN** client `svc` as above
- **WHEN** it sends the request without a client certificate
- **THEN** the answer is 401 `invalid_client` saying a certificate is needed

#### Scenario: Expired client certificate
- **GIVEN** client `svc` as above and its certificate valid for one day
- **WHEN** the test clock is moved forward two days and `svc` sends the request with that certificate
- **THEN** the answer is 401 `invalid_client`

#### Scenario: Certificate with a secret
- **GIVEN** client `svc` as above
- **WHEN** it presents its certificate and also sends a `client_secret`
- **THEN** the answer is 401 `invalid_client`

#### Scenario: Introspection with a certificate
- **GIVEN** client `svc` as above and an access token
- **WHEN** `svc` introspects the token with its certificate
- **THEN** the answer is 200 with `active` `true`

### Requirement: A certificate matches the registered subject
A `tls_client_auth` client SHALL register exactly one of `tls_client_auth_subject_dn` (an RFC 4514 distinguished name, compared as a name: attribute types without regard to case, spaces around separators ignored, escaped values decoded, RDNs in order) and `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, `tls_client_auth_san_email` (equal to one subject alternative name of that type). A certificate whose subject or names do not match MUST be refused.

#### Scenario: Distinguished name written differently
- **GIVEN** client `svc` with `tls_client_auth_subject_dn` `cn=svc, o=Example`
- **WHEN** it presents a trusted certificate whose subject is `CN=svc,O=Example`
- **THEN** it is authenticated

#### Scenario: Names in another order
- **GIVEN** client `svc` with `tls_client_auth_subject_dn` `O=Example,CN=svc`
- **WHEN** it presents a trusted certificate whose subject is `CN=svc,O=Example`
- **THEN** the answer is 401 `invalid_client`

#### Scenario: Subject alternative name
- **GIVEN** client `svc` with `tls_client_auth_san_dns` `svc.example.test`
- **WHEN** it presents a trusted certificate with DNS names `a.example.test` and `svc.example.test`, and then one with only `a.example.test`
- **THEN** the first is authenticated and the second gets 401 `invalid_client`

### Requirement: Clients authenticate with a self-signed certificate
A client with `token_endpoint_auth_method` `self_signed_tls_client_auth` SHALL be authenticated when the request's certificate is byte for byte the first `x5c` certificate of a key in the client's `jwks` or at its `jwks_uri`; no chain or validity period is checked. Another certificate MUST get 401 `invalid_client`. A key whose `x5c` certificate holds another public key than the key itself MUST make the key set invalid.

#### Scenario: Registered self-signed certificate
- **GIVEN** client `dev` with `self_signed_tls_client_auth` and certificate `C` in `x5c` of its `jwks`
- **WHEN** `dev` sends a client credentials request with `C`
- **THEN** the answer is 200

#### Scenario: Another self-signed certificate
- **GIVEN** client `dev` as above
- **WHEN** it presents a self-signed certificate with the same subject and another key
- **THEN** the answer is 401 `invalid_client`

#### Scenario: Certificate from the key set URL
- **GIVEN** client `dev` with `self_signed_tls_client_auth` and a `jwks_uri` serving certificate `C`
- **WHEN** `dev` sends a request with `C`
- **THEN** the answer is 200

#### Scenario: x5c with another key
- **WHEN** the configuration gives a client a JWK whose `x5c` certificate holds another key
- **THEN** loading fails naming the key and `x5c`

### Requirement: mTLS client settings are validated
The configuration, admin form, registration and test API client update SHALL accept the mTLS methods and bound tokens under one set of rules: both need `tls.client_certificates`; a method is for confidential clients without a secret; `tls_client_auth` needs `tls.client_ca` and exactly one valid subject setting; `self_signed_tls_client_auth` needs keys. Registration SHALL return what it stored. A broken rule MUST be refused by name, storing nothing.

#### Scenario: Two subject settings
- **WHEN** the configuration gives client `svc` both `tls_client_auth_subject_dn` and `tls_client_auth_san_dns`
- **THEN** loading fails naming the two settings

#### Scenario: Method without client certificates
- **WHEN** the configuration gives a client `tls_client_auth` while `tls.client_certificates` is off
- **THEN** loading fails naming `tls.client_certificates`

#### Scenario: Registering an mTLS client
- **GIVEN** registration on and the server asking for client certificates with a CA
- **WHEN** an app registers with `token_endpoint_auth_method` `tls_client_auth`, `tls_client_auth_san_dns` `svc.example.test` and `tls_client_certificate_bound_access_tokens` `true`
- **THEN** the answer is 201 with those three members and no `client_secret`, and the client authenticates with a matching certificate

#### Scenario: Registration without a subject
- **WHEN** an app registers with `tls_client_auth` and no subject setting
- **THEN** the answer is 400 `invalid_client_metadata` naming the subject settings

#### Scenario: Admin form sets mTLS
- **GIVEN** the server asking for client certificates with a CA
- **WHEN** the administrator saves client `svc` with method `tls_client_auth`, subject DN `CN=svc` and bound tokens on
- **THEN** the client page shows those settings and `svc` authenticates with a matching certificate

#### Scenario: Admin form refuses an invalid name
- **WHEN** the administrator saves a `tls_client_auth` client with subject DN `CN=svc,=x`
- **THEN** the form is shown again with an error naming the subject DN, and the client is unchanged

### Requirement: Certificate-bound access tokens
For a client with `tls_client_certificate_bound_access_tokens`, access tokens from the token endpoint SHALL carry `cnf` `x5t#S256` (base64url SHA-256 of the request's DER certificate) and keep their `token_type`; a public client SHALL get them with a certificate and no authentication. A token request without a certificate MUST get 400 `invalid_request`, and an authorization request returning an access token MUST get `invalid_request`.

#### Scenario: Bound token
- **GIVEN** client `svc` with `tls_client_auth` and bound tokens, and certificate `C`
- **WHEN** it redeems an authorization code with `C`
- **THEN** the access token's `cnf` `x5t#S256` is `C`'s thumbprint and `token_type` is `Bearer`

#### Scenario: Bound token without a certificate
- **GIVEN** public client `app` with bound tokens
- **WHEN** it redeems an authorization code without a certificate
- **THEN** the answer is 400 `invalid_request` and the code is not used up

#### Scenario: Implicit token for a bound client
- **GIVEN** client `app` with bound tokens and the implicit access token allowed
- **WHEN** it sends an authorization request with `response_type` `id_token token`
- **THEN** it is redirected with `error` `invalid_request`

#### Scenario: Public client's refresh token bound
- **GIVEN** public client `app` with bound tokens, signed in with certificate `C`, holding a refresh token
- **WHEN** it refreshes with `C`, and then with the new refresh token and another certificate
- **THEN** the first gets 200 with an access token bound to `C`, and the second 400 `invalid_grant`

#### Scenario: Bound opaque token introspected
- **GIVEN** the Auth0 profile, client `svc` with bound tokens, and an opaque access token (no audience) issued at IdPify's root token path with certificate `C`
- **WHEN** `svc` introspects it
- **THEN** the answer has `cnf` `x5t#S256` `C`'s thumbprint

### Requirement: Userinfo checks the certificate of a bound token
Userinfo SHALL accept a certificate-bound access token only over a connection whose client certificate has the token's `x5t#S256`. Without a certificate, or with another one, it MUST answer 401 with `WWW-Authenticate` `error="invalid_token"`.

#### Scenario: Userinfo with the bound certificate
- **GIVEN** an access token bound to certificate `C`
- **WHEN** userinfo is called with the token over a connection with `C`
- **THEN** the answer is 200

#### Scenario: Userinfo without the bound certificate
- **GIVEN** an access token bound to certificate `C`
- **WHEN** userinfo is called with the token without a certificate, and again with another certificate
- **THEN** both answers are 401 `invalid_token`

### Requirement: Discovery advertises mTLS
With `tls.client_certificates`, the root discovery document SHALL list `self_signed_tls_client_auth`, and `tls_client_auth` when `tls.client_ca` is set, in `token_endpoint_auth_methods_supported`, and carry `tls_client_certificate_bound_access_tokens` `true`. Without it the document MUST list neither method and MUST NOT carry the member.

#### Scenario: Discovery with client certificates
- **GIVEN** the server asking for client certificates with a CA
- **WHEN** a client reads the discovery document
- **THEN** it lists both methods and `tls_client_certificate_bound_access_tokens` is `true`

#### Scenario: Discovery without client certificates
- **WHEN** a client reads the discovery document of a server that does not ask for certificates
- **THEN** neither method is listed and `tls_client_certificate_bound_access_tokens` is absent

### Requirement: Certificate-bound tokens can be broken on purpose
A bound client with fault `mtls_wrong_x5t` SHALL receive access tokens whose `cnf` `x5t#S256` is not its certificate's thumbprint; with `mtls_no_cnf`, access tokens without `x5t#S256`. Userinfo over a connection with the client's certificate MUST refuse the first with 401; a client without bound tokens MUST be unaffected.

#### Scenario: Broken certificate-bound tokens
- **GIVEN** bound client `svc` with fault `mtls_wrong_x5t`, and bound client `svc2` with `mtls_no_cnf`
- **WHEN** each gets a client credentials token with its certificate
- **THEN** `svc`'s token has another `x5t#S256` and userinfo refuses it with 401 over `svc`'s connection, and `svc2`'s token has no `cnf`

#### Scenario: Fault on an unbound client
- **GIVEN** client `web` without bound tokens and fault `mtls_wrong_x5t`
- **WHEN** it gets a token
- **THEN** the token has no `cnf`

### Requirement: The test API issues certificate-bound tokens
`POST /test/token` SHALL accept an optional `x5t_s256` and then return an access token whose `cnf` `x5t#S256` is that value. An `x5t_s256` that is not 43 base64url characters MUST get 400.

#### Scenario: Certificate-bound test token
- **GIVEN** the test API on
- **WHEN** a test asks for a token for `web` and `alice` with `x5t_s256` the thumbprint of certificate `C`
- **THEN** the access token has that `cnf` `x5t#S256`, and userinfo accepts it over a connection with `C` and refuses it without

#### Scenario: Malformed test x5t_s256
- **GIVEN** the test API on
- **WHEN** a test asks for a token with `x5t_s256` `abc`
- **THEN** the answer is 400

### Requirement: A client can be a FAPI 2.0 client
A client SHALL accept a `fapi` setting from the configuration, the admin form and the test API: empty (no FAPI rules), `2.0` (the FAPI 2.0 Security Profile) or `2.0-message-signing` (that profile and FAPI 2.0 Message Signing). Other values MUST be refused, naming `fapi` and the accepted values. Registration MUST NOT set it. The client list MUST mark FAPI clients, and other clients MUST behave as before.

#### Scenario: FAPI client in the configuration
- **GIVEN** client `bank` configured with `fapi` `2.0` and settings that fit the profile
- **WHEN** an administrator opens the client list and the client's page
- **THEN** the list shows a "FAPI 2.0" badge for `bank`, and the form shows "FAPI 2.0 Security Profile" selected

#### Scenario: Unknown FAPI value
- **WHEN** the configuration sets client `bank`'s `fapi` to `1.0`
- **THEN** loading fails with a message naming client `bank`, `fapi` and the values `2.0` and `2.0-message-signing`

#### Scenario: Registration cannot set FAPI
- **GIVEN** registration is enabled
- **WHEN** an app registers with `fapi` `2.0` in its metadata
- **THEN** the registered client has no FAPI setting, and its plain authorization requests are not refused for FAPI reasons

#### Scenario: Ordinary clients unchanged
- **GIVEN** client `web` without `fapi`, on a server that also has a FAPI client
- **WHEN** `web` sends a plain authorization request with `code_challenge_method=plain` and redeems the code with its secret and no DPoP proof
- **THEN** it receives a code and unbound tokens as before

### Requirement: A FAPI client is confidential and authenticates with a key or certificate
A FAPI client MUST be confidential, MUST authenticate with `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`, and MUST NOT allow implicit ID tokens or access tokens. The configuration, the admin form and the test API MUST refuse a FAPI client that breaks a FAPI settings rule, with a message that names the setting and says how to fix it, and a refused update MUST change nothing.

#### Scenario: FAPI client that fits
- **GIVEN** an https issuer with PS256 and ES256 enabled
- **WHEN** the configuration has client `bank` with `fapi` `2.0`, `token_endpoint_auth_method` `private_key_jwt`, a key set, redirect URI `https://bank.test/cb`, and PS256 ID and access token algorithms
- **THEN** the server starts and `bank` is stored with `fapi` `2.0`

#### Scenario: Secret authentication refused
- **WHEN** the configuration has FAPI client `bank` authenticating with a client secret, or with `client_secret_jwt`
- **THEN** loading fails with a message naming `bank` and `token_endpoint_auth_method`, and saying that FAPI 2.0 clients use `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`

#### Scenario: Public client refused
- **WHEN** the configuration has FAPI client `app` with `public` `true`
- **THEN** loading fails with a message naming `app` and saying that FAPI 2.0 clients must be confidential

#### Scenario: Implicit switches refused
- **WHEN** the configuration has FAPI client `bank` with `implicit_id_token` or `implicit_access_token` on
- **THEN** loading fails with a message naming the setting and saying that FAPI 2.0 allows only the code response type

#### Scenario: Admin form refuses a FAPI client that does not fit
- **GIVEN** client `web` that authenticates with a secret
- **WHEN** an administrator sets "FAPI 2.0" to "FAPI 2.0 Security Profile" on `web`'s form and saves
- **THEN** the page answers 400 with a message naming the client authentication setting, and `web` is stored unchanged

#### Scenario: Test API refuses a FAPI client that does not fit
- **WHEN** a test sends `PATCH /test/clients/web` with `{"fapi": "2.0"}` for client `web` that authenticates with a secret
- **THEN** the answer is 400 naming `token_endpoint_auth_method`, and `web` is unchanged

### Requirement: A FAPI client uses https
Each redirect URI of a FAPI client MUST be https, or http on the loopback IP address 127.0.0.1 or [::1] (RFC 8252 section 7.3), and a FAPI client MUST be refused unless the server's issuer is https.

#### Scenario: Plain http redirect URI refused
- **WHEN** FAPI client `bank` has redirect URI `http://bank.test/cb`, and FAPI client `cli` has `http://127.0.0.1/cb`, and FAPI client `dev` has `http://localhost/cb`
- **THEN** loading fails naming `bank`'s redirect URI and saying that it must use https, loading `dev` fails the same way, and with only `cli` the server starts

#### Scenario: http issuer refused
- **GIVEN** the issuer `http://localhost:8080`
- **WHEN** the configuration has a FAPI client that otherwise fits
- **THEN** loading fails with a message saying that FAPI 2.0 clients need an https issuer, and pointing to the TLS settings

### Requirement: A FAPI client's tokens are signed with FAPI algorithms
A FAPI client's ID token and access token signing algorithms MUST be set to PS256, ES256 or EdDSA, as the default RS256 is not allowed, and its authorization response and userinfo algorithms MUST be one of those three where set.

#### Scenario: Algorithm outside FAPI refused
- **WHEN** FAPI client `bank` has no `id_token_signed_response_alg`, or has `access_token_signed_response_alg` `RS256`
- **THEN** loading fails with a message naming the setting and saying that FAPI 2.0 allows PS256, ES256 or EdDSA, enabled in `signing.algorithms`

### Requirement: A FAPI client's authorization requests are pushed and protected by PKCE
For a FAPI client, the authorization endpoint MUST accept only a `request_uri` that the client pushed (RFC 9126), and the pushed request MUST carry `redirect_uri`, `response_type=code` and a PKCE `code_challenge` with method `S256`. Otherwise `/par` MUST answer 400 `invalid_request`, and a plain authorization request MUST give the client `invalid_request` without a sign-in page. The successful authorization response MUST carry `iss`. The code MUST be valid for at most 60 seconds and only once.

#### Scenario: FAPI authorization succeeds
- **GIVEN** FAPI client `bank`
- **WHEN** `bank` pushes a request with its assertion, `redirect_uri`, `response_type=code` and an S256 `code_challenge`, and a signed-in browser uses the `request_uri`
- **THEN** the browser is redirected to the redirect URI with a `code` and `iss` equal to the issuer

#### Scenario: Plain authorization request refused
- **GIVEN** FAPI client `bank`
- **WHEN** a browser sends a complete authorization request for `bank` that was not pushed
- **THEN** the browser is redirected to the redirect URI with `error=invalid_request`, and no sign-in page is shown

#### Scenario: Pushed request without PKCE or with plain PKCE refused
- **GIVEN** FAPI client `bank`
- **WHEN** it pushes a request without `code_challenge`, and another with `code_challenge_method=plain`
- **THEN** both answers are 400 `invalid_request` naming PKCE with S256, and no `request_uri` is issued

#### Scenario: Pushed request without redirect URI refused
- **GIVEN** FAPI client `bank` with one registered redirect URI
- **WHEN** it pushes an otherwise valid request without `redirect_uri`
- **THEN** the answer is 400 `invalid_request` naming `redirect_uri`

#### Scenario: Other response types refused
- **GIVEN** FAPI client `bank`
- **WHEN** it pushes a request with `response_type=code id_token`
- **THEN** the answer is 400 and no `request_uri` is issued

#### Scenario: Code lifetime
- **GIVEN** a code issued to FAPI client `bank`
- **WHEN** the test clock moves 61 seconds forward and `bank` redeems the code
- **THEN** the answer is 400 `invalid_grant`

### Requirement: A FAPI client authenticates with FAPI algorithms and the issuer as audience
A FAPI client's client assertion MUST be signed with PS256, ES256 or EdDSA. Its `aud` MUST be exactly the issuer, as a string. An `aud` array or the token endpoint's URL MUST be refused with 401 `invalid_client`, at every endpoint that authenticates clients. A FAPI client using mutual TLS authenticates as other mutual TLS clients do.

#### Scenario: Issuer as audience accepted
- **GIVEN** FAPI client `bank` with a PS256 key
- **WHEN** it redeems a code with a PS256 assertion whose `aud` is the issuer as a string, and a DPoP proof
- **THEN** it receives tokens

#### Scenario: Endpoint URL or array as audience refused
- **GIVEN** FAPI client `bank`
- **WHEN** it sends an assertion whose `aud` is the token endpoint's URL, and another whose `aud` is an array holding only the issuer
- **THEN** both answers are 401 `invalid_client`, and the descriptions say the `aud` must be the issuer as a string

#### Scenario: RS256 assertion refused
- **GIVEN** FAPI client `bank` with an RSA key
- **WHEN** it sends an RS256-signed assertion that is otherwise valid
- **THEN** the answer is 401 `invalid_client`, saying that FAPI 2.0 allows PS256, ES256 or EdDSA, and the assertion's `jti` is not recorded

### Requirement: A FAPI client gets only sender-constrained tokens
Every token request from a FAPI client MUST bind the access token to a DPoP key (a valid proof) or to the connection's client certificate. A request with neither MUST get 400 `invalid_request` before any code or refresh token is used. A DPoP proof MUST be signed with PS256, ES256 or EdDSA, else 400 `invalid_dpop_proof`.

#### Scenario: DPoP-bound tokens
- **GIVEN** FAPI client `bank` and a code for it
- **WHEN** `bank` redeems the code with an ES256 DPoP proof
- **THEN** the answer has `token_type` `DPoP`, and the access token's `cnf.jkt` is the proof key's thumbprint

#### Scenario: Certificate-bound tokens
- **GIVEN** FAPI client `mtls-bank` with `tls_client_auth` and a code for it
- **WHEN** it redeems the code over a connection with its certificate and without a DPoP proof
- **THEN** the access token's `cnf` carries `x5t#S256` of that certificate

#### Scenario: Unbound token refused
- **GIVEN** FAPI client `bank` with `private_key_jwt` and a code for it
- **WHEN** it redeems the code without a DPoP proof and without a client certificate
- **THEN** the answer is 400 `invalid_request`, saying that FAPI 2.0 needs a DPoP proof or a client certificate, and redeeming the code with a proof then succeeds

#### Scenario: Client credentials are bound too
- **GIVEN** FAPI client `bank`
- **WHEN** it asks for client credentials tokens with a DPoP proof, and again without
- **THEN** the first answer carries a DPoP-bound access token, and the second is 400 `invalid_request`

#### Scenario: RS256 DPoP proof refused
- **GIVEN** FAPI client `bank` and a code for it
- **WHEN** it redeems the code with a valid RS256 DPoP proof
- **THEN** the answer is 400 `invalid_dpop_proof`, and the code is not used up

### Requirement: A FAPI client uses only FAPI grants and APIs
A FAPI client MUST NOT use the password, device or CIBA grants: the token endpoint, device authorization and `/bc-authorize` MUST answer `unauthorized_client`. A request for an API whose access tokens are signed with an algorithm FAPI does not allow MUST be refused with `invalid_scope`.

#### Scenario: Grants outside FAPI refused
- **GIVEN** the password grant, the device flow and CIBA are enabled, and FAPI client `bank`
- **WHEN** `bank` asks for a password grant, a device authorization and a CIBA request
- **THEN** each answer is 400 `unauthorized_client`

#### Scenario: API with a non-FAPI algorithm refused
- **GIVEN** API client `ledger` whose access tokens are signed with RS256, and FAPI client `bank`
- **WHEN** `bank` pushes a request for scope `api://ledger/read`
- **THEN** the answer is 400 `invalid_scope` naming the API's algorithm

### Requirement: A FAPI client's refresh tokens are not rotated
A refresh with a FAPI client's refresh token MUST NOT replace it: the answer MUST NOT carry a new refresh token, and the same refresh token MUST keep working until it expires or is revoked. Each refresh MUST again bind the new access token as a FAPI client's tokens are bound.

#### Scenario: Same refresh token keeps working
- **GIVEN** FAPI client `bank` with a refresh token from a code grant with `offline_access`
- **WHEN** `bank` refreshes twice with that token and DPoP proofs
- **THEN** both answers carry a new DPoP-bound access token and no `refresh_token`

#### Scenario: Refresh without binding refused
- **GIVEN** FAPI client `bank` with a refresh token
- **WHEN** `bank` refreshes without a DPoP proof or client certificate
- **THEN** the answer is 400 `invalid_request`, and the refresh token still works with a proof

### Requirement: Message Signing clients sign their pushed requests
A client with `fapi` `2.0-message-signing` MUST follow every rule for `2.0`, and each pushed request MUST be a request object (`request`) signed with PS256, ES256 or EdDSA by one of its keys, with `aud` being or containing the issuer, `nbf` at most 60 minutes in the past and `exp` at most 60 minutes after `nbf`; `typ` `oauth-authz-req+jwt` MUST be accepted. Otherwise `/par` MUST answer 400 `invalid_request_object`.

#### Scenario: Signed request and signed response
- **GIVEN** client `bank` with `fapi` `2.0-message-signing`
- **WHEN** `bank` pushes a PS256-signed request object with `aud` the issuer, `nbf` now, `exp` 10 minutes later, `typ` `oauth-authz-req+jwt` and `response_mode=jwt`, and a signed-in browser uses the `request_uri`
- **THEN** the redirect carries only `response`, a JWT signed with the client's authorization response algorithm that holds `code`, `state` and `iss`

#### Scenario: Unsigned pushed request refused
- **GIVEN** Message Signing client `bank`
- **WHEN** it pushes plain form parameters without `request`
- **THEN** the answer is 400 `invalid_request_object`, and no `request_uri` is issued

#### Scenario: Request object time and audience rules
- **GIVEN** Message Signing client `bank`
- **WHEN** it pushes request objects without `aud`, without `nbf`, with `nbf` 61 minutes in the past, and with `exp` 61 minutes after `nbf`
- **THEN** each answer is 400 `invalid_request_object` naming the claim

### Requirement: Message Signing clients get signed authorization responses
A Message Signing client's pushed request MUST name `response_mode` `jwt` or one of its transports, else 400 `invalid_request`, so that every authorization response, errors included, is a signed JARM `response`.

#### Scenario: Response mode without JARM refused
- **GIVEN** Message Signing client `bank`
- **WHEN** it pushes a valid signed request object with `response_mode=query`
- **THEN** the answer is 400 `invalid_request` saying that a JARM response mode is required

### Requirement: Emulated providers' paths refuse FAPI clients
At an emulation profile's provider paths, the authorization endpoint, `/par` and the token endpoint MUST refuse a FAPI client with `unauthorized_client`. A FAPI client MUST keep working at IdPify's own paths under every profile.

#### Scenario: FAPI client at a provider path
- **GIVEN** the Keycloak profile and FAPI client `bank`
- **WHEN** `bank` pushes a request to the realm's PAR endpoint
- **THEN** the answer is 400 `unauthorized_client`

#### Scenario: FAPI client at IdPify's own paths under a profile
- **GIVEN** the Keycloak profile and FAPI client `bank`
- **WHEN** `bank` pushes to `/par`, signs in and redeems the code at `/token` with a DPoP proof
- **THEN** it receives DPoP-bound tokens

### Requirement: Deleting a registration ends what the client holds
When a dynamically registered client is deleted through its registration client URI, the system MUST end what it holds for every user as an administrator's deletion does.

#### Scenario: A deleted registration's tokens end
- **GIVEN** a registered client with a refresh token for `alice`
- **WHEN** it is deleted through its registration client URI, and a client with the same ID and settings is created again
- **THEN** the refresh token gets 400 `invalid_grant`

### Requirement: Registered clients do not make IdPify call local addresses
Unless `registration.allow_local_urls` is set, registration MUST refuse with `invalid_client_metadata` a URL IdPify calls (`backchannel_logout_uri`, `backchannel_client_notification_endpoint`, `jwks_uri`, `request_uris`) at `localhost`, a name below it, or a local address (loopback, private, link-local, multicast, unspecified, `0.0.0.0/8`, `100.64.0.0/10`). Calls to a registered client's URLs MUST NOT connect to a local address. Other clients SHALL keep calling any address.

#### Scenario: Registered URL at a local address
- **GIVEN** registration is enabled, with CIBA
- **WHEN** a client registers with one of those URLs at `127.0.0.1`, `localhost`, `app.localhost`, `[::1]`, `10.0.0.5`, `192.168.1.1`, `172.16.0.1`, `169.254.169.254`, `[fe80::1]`, `0.0.0.0`, `100.100.100.200` or `[::ffff:127.0.0.1]`
- **THEN** the answer is 400 `invalid_client_metadata`, and the same URLs at `app.example` are registered with 201

#### Scenario: Local URLs allowed by the operator
- **GIVEN** registration is enabled with `registration.allow_local_urls`
- **WHEN** a client registers with `backchannel_logout_uri` `http://127.0.0.1:8080/bcl`
- **THEN** the answer is 201

#### Scenario: Local address reached only at connect time
- **GIVEN** a stored registered `private_key_jwt` client whose `jwks_uri` is on a server at a loopback address
- **WHEN** it authenticates at `/token` with an assertion
- **THEN** the answer is 401, the server gets no request, and a client from the configuration file with the same `jwks_uri` has its keys fetched

### Requirement: A failed refetch ends the fetched keys
When a client's key set at its `jwks_uri` is fetched again and the fetch fails or the set is refused (an empty set included), the system MUST NOT keep using the earlier set: JWTs of that client SHALL be refused with `invalid_client` until a fetch succeeds.

#### Scenario: Stale keys after a failed refetch
- **GIVEN** a `private_key_jwt` client whose `jwks_uri` served key `k1`, used for an assertion
- **WHEN** six minutes later the URL answers 500, or an empty set, and the client sends an assertion signed with `k1`
- **THEN** the answer is 401 `invalid_client`
