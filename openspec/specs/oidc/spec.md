# oidc Specification

## Purpose
The OpenID Connect and OAuth 2.0 core: discovery, the authorization endpoint, the token endpoint and its grants, userinfo, introspection and revocation, implicit and hybrid responses, consent, API scopes and token exchange.

## Requirements

### Requirement: Provider metadata is published at the well-known paths
The system SHALL serve the same JSON metadata document at `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`. Its `issuer` SHALL be the OIDC issuer: the configured issuer, or with an Entra tenant ID the tenant issuer `{issuer}/{tenant_id}/v2.0`. Every endpoint URL SHALL be the configured issuer followed by the endpoint path.

#### Scenario: OpenID Connect discovery
- **GIVEN** no Entra tenant ID
- **WHEN** a client requests `GET /.well-known/openid-configuration`
- **THEN** the response is 200 JSON whose `issuer` is the configured issuer and whose `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `end_session_endpoint`, `introspection_endpoint` and `revocation_endpoint` are the issuer followed by `/authorize`, `/token`, `/userinfo`, `/jwks`, `/logout`, `/introspect` and `/revoke`

#### Scenario: OAuth authorization server metadata
- **WHEN** a client requests `GET /.well-known/oauth-authorization-server`
- **THEN** the response is the same document

#### Scenario: Root discovery with a tenant
- **GIVEN** Entra tenant ID `T`
- **WHEN** a client requests `GET /.well-known/openid-configuration`
- **THEN** the `issuer` is `{issuer}/T/v2.0` and the endpoint URLs are unchanged

### Requirement: Metadata states what is supported
The metadata SHALL list exactly what is implemented: response types `code` and the five implicit and hybrid ones; modes `query`, `fragment`, `form_post` and the four JARM modes; grants `authorization_code`, `implicit`, `refresh_token`, `client_credentials` and each optional grant; enabled algorithms; PKCE `S256`, `plain`; client auth `client_secret_basic`, `client_secret_post`, `none`, `private_key_jwt`, `client_secret_jwt`; ACR `1fa`, `mfa`; the `iss` parameter; `request` and `request_uri`.

#### Scenario: Supported features
- **GIVEN** the password grant is off
- **WHEN** a client reads the metadata
- **THEN** `response_types_supported` is `["code","id_token","id_token token","code id_token","code token","code id_token token"]`, `response_modes_supported` is `["query","fragment","form_post","jwt","query.jwt","fragment.jwt","form_post.jwt"]`, `authorization_signing_alg_values_supported` is `["RS256"]`, `grant_types_supported` holds the four grants, `id_token_signing_alg_values_supported` is `["RS256"]`, `code_challenge_methods_supported` is `["S256","plain"]`, `token_endpoint_auth_methods_supported` holds the three methods, `private_key_jwt` and `client_secret_jwt`, and `acr_values_supported` is `["1fa","mfa"]`

#### Scenario: Capability flags
- **WHEN** a client reads the metadata
- **THEN** `authorization_response_iss_parameter_supported` is `true`, `request_parameter_supported` is `true`, `request_uri_parameter_supported` is `true` and `require_request_uri_registration` is `true`

#### Scenario: Password grant listed
- **GIVEN** the password grant is on
- **WHEN** a client reads the metadata
- **THEN** `grant_types_supported` holds the four grants and `password`

#### Scenario: Extra signing algorithms listed
- **GIVEN** `signing.algorithms` `["ES256","PS256"]`
- **WHEN** a client reads the metadata at the root and at an Entra tenant path
- **THEN** `id_token_signing_alg_values_supported` is `["RS256","PS256","ES256"]` in both

### Requirement: Signing key is published as a JWKS
The system SHALL serve a JSON Web Key Set at `/jwks` holding, for RS256 and each other enabled algorithm, the public key that signs with it and, after a key rotation and until retirement, its previous key, current keys first, each marked with its `alg` and `use` `sig`. The response SHALL be cacheable.

#### Scenario: Key set
- **WHEN** a client requests `GET /jwks`
- **THEN** the response is 200 with a JSON content type and a `Cache-Control` header carrying `max-age`, and `keys` holds one key with `kty` `RSA`, `alg` `RS256` and `use` `sig`

#### Scenario: Key set with an EC key
- **GIVEN** `signing.algorithms` `["ES256"]`
- **WHEN** a client requests `GET /jwks`
- **THEN** `keys` holds the RS256 key first and then a key with `kty` `EC`, `crv` `P-256`, 32-byte `x` and `y`, `alg` `ES256` and `use` `sig`, and no private member

### Requirement: Issued tokens verify with the published key
Every ID token and access token the system issues MUST be a JWS signed with the algorithm chosen for it (RS256 unless the client chose another) whose `kid` names a published key of that algorithm and whose signature verifies with that key.

#### Scenario: Independent verification
- **GIVEN** an ID token and an access token from the token endpoint
- **WHEN** a verifier rebuilds the RSA public key from the JWKS `n` and `e` and checks each token's signature with a standard RSA PKCS#1 v1.5 SHA-256 verification
- **THEN** both signatures verify, and each token's header has `alg` `RS256` and the `kid` of the published key

#### Scenario: Independent verification of PS256 and ES256
- **GIVEN** PS256 and ES256 enabled, and tokens issued to a client with ID token algorithm `ES256` and access token algorithm `PS256`
- **WHEN** a verifier rebuilds each key from the JWKS and checks the ID token with ECDSA P-256 SHA-256 over the raw 64-byte `r||s` signature and the access token with RSA-PSS SHA-256 with a 32-byte salt
- **THEN** both signatures verify, and each header has the `alg` and `kid` of the key used

### Requirement: Metadata lists the supported scopes
The metadata SHALL list in `scopes_supported` exactly the scopes with a meaning of their own: `openid`, `profile`, `email`, `groups` and `offline_access`, the last being what a client asks for to get a refresh token. The list SHALL be the same at the root and at every profile discovery path.

#### Scenario: Scopes listed
- **WHEN** a client reads the metadata at the root and at an Entra tenant path
- **THEN** `scopes_supported` is exactly `["openid","profile","email","groups","offline_access"]` in both, without API scopes or any other value

### Requirement: Client and redirect URI are checked before anything is sent back
The system MUST identify the client and its redirect URI before answering through that URI. A request naming an unknown client, or a redirect URI that is not registered for the client exactly as given (apart from the port of a loopback redirect URI), MUST get a 400 error page and MUST NOT be redirected. The redirect URI MAY be omitted when the client has exactly one registered.

#### Scenario: Unknown client
- **WHEN** a browser requests `/authorize` with a `client_id` that is not registered
- **THEN** the response is 400 with an "Unknown client" page and no redirect

#### Scenario: Unregistered redirect URI
- **WHEN** a browser requests `/authorize` for a registered client with a `redirect_uri` that is not registered for it
- **THEN** the response is 400 with an "Invalid redirect_uri" page and no `Location` header

#### Scenario: Redirect URI omitted with one registered
- **GIVEN** a client with exactly one registered redirect URI
- **WHEN** a browser requests `/authorize` without `redirect_uri`
- **THEN** the request proceeds and that URI is used

#### Scenario: Redirect URI omitted with several registered
- **GIVEN** a client with two registered redirect URIs
- **WHEN** a browser requests `/authorize` without `redirect_uri`
- **THEN** the response is 400 with an "Invalid redirect_uri" page

#### Scenario: Malformed query
- **WHEN** a browser requests `/authorize` with a query string that cannot be parsed
- **THEN** the response is 400 with an "Invalid request" page

### Requirement: Other request errors are reported to the client
Once client and redirect URI are known, the system SHALL report a bad request to the client at its redirect URI with an `error` code, the request's `state` when one was sent, the issuer in `iss`, and no `code` or token. The error SHALL be delivered in the request's response mode, which defaults to the query for `code` and to the fragment for the implicit and hybrid response types.

#### Scenario: Unsupported response type
- **WHEN** a request has a `response_type` that is not `code` or one of the implicit and hybrid types, or none
- **THEN** the client receives `error=unsupported_response_type`

#### Scenario: Unsupported response mode
- **WHEN** a request with `response_type=code` has a `response_mode` other than `query`, `fragment`, `form_post`, `jwt`, `query.jwt`, `fragment.jwt` or `form_post.jwt`
- **THEN** the client receives `error=invalid_request` by query redirect

#### Scenario: Request object
- **WHEN** a request carries a `request_uri` that the system did not issue and the client did not register
- **THEN** the client receives `error=invalid_request_uri` and the system makes no request to that URI

#### Scenario: Bad PKCE method
- **WHEN** a request has a `code_challenge` with a `code_challenge_method` other than `S256` or `plain`
- **THEN** the client receives `error=invalid_request`

#### Scenario: Bad max_age
- **WHEN** a request has a `max_age` that is not a non-negative integer
- **THEN** the client receives `error=invalid_request`

#### Scenario: State and issuer on errors
- **WHEN** a request with `state=xyz` fails with a reportable error
- **THEN** the client receives `state=xyz` and `iss` equal to the issuer

### Requirement: Public clients must use PKCE
The system MUST refuse an authorization request whose response type includes `code` from a public client that carries no `code_challenge`. A response type without `code` does not need one.

#### Scenario: Public client without a code challenge
- **GIVEN** a public client
- **WHEN** it sends an authorization request without `code_challenge`
- **THEN** the client receives `error=invalid_request`

#### Scenario: Confidential client without a code challenge
- **GIVEN** a confidential client
- **WHEN** it sends an authorization request without `code_challenge`
- **THEN** the request proceeds

#### Scenario: Public client hybrid request without a code challenge
- **GIVEN** a public client with "allow ID tokens" on
- **WHEN** it sends a request with `response_type=code id_token`, a `nonce` and no `code_challenge`
- **THEN** the client receives `error=invalid_request` in the fragment

#### Scenario: Public client implicit request without a code challenge
- **GIVEN** a public client with "allow ID tokens" on
- **WHEN** it sends a request with `response_type=id_token`, a `nonce` and no `code_challenge`
- **THEN** the request proceeds

### Requirement: A signed-in user gets an authorization code
When the user is signed in as the request demands, the system SHALL redirect the browser to the redirect URI with a `code`, the request's `state`, and `iss`. A code SHALL be valid for one minute.

#### Scenario: Code after sign-in
- **GIVEN** a browser with no session
- **WHEN** it sends a valid authorization request with `state=st1` and the user signs in
- **THEN** the browser is redirected to the redirect URI with a `code`, `state=st1` and `iss` equal to the issuer

#### Scenario: Existing session is reused
- **GIVEN** a browser with a session
- **WHEN** it sends a valid authorization request
- **THEN** the browser is redirected with a `code` without a sign-in page

#### Scenario: Code older than a minute
- **GIVEN** a code issued more than one minute ago
- **WHEN** the client redeems it
- **THEN** the token endpoint answers 400 `invalid_grant`

### Requirement: Response can be delivered by form post
With `response_mode=form_post` the system SHALL answer with a page that posts the response parameters to the redirect URI, for errors as well as codes. Parameter values MUST be HTML-escaped.

#### Scenario: Code by form post
- **GIVEN** a request with `response_mode=form_post` and a `state` containing `<` and `>`
- **WHEN** the user signs in
- **THEN** the response is a 200 page with a form whose action is the redirect URI and whose fields hold a redeemable `code`, the exact `state` and `iss`

#### Scenario: Error by form post
- **WHEN** a request with `response_mode=form_post` fails with `unsupported_response_type`
- **THEN** the response is a page posting `error=unsupported_response_type` to the redirect URI

### Requirement: The client can force a fresh sign-in
With `prompt=login`, or when the session's authentication is older than `max_age` seconds, the system SHALL make the user sign in again even though a session exists. One fresh sign-in MUST satisfy the request.

#### Scenario: prompt=login
- **GIVEN** a browser with a session
- **WHEN** it sends a request with `prompt=login`
- **THEN** the sign-in page is shown, and after one sign-in the client receives a code

#### Scenario: max_age exceeded
- **GIVEN** a browser with a session
- **WHEN** it sends a request with `max_age=0`
- **THEN** the sign-in page is shown, and after one sign-in the client receives a code

#### Scenario: max_age not exceeded
- **GIVEN** a browser with a session just created
- **WHEN** it sends a request with `max_age=3600`
- **THEN** the client receives a code without a sign-in page

### Requirement: prompt=none never shows a page
With `prompt=none` the system MUST NOT show a sign-in page. It SHALL return a code when the session satisfies the request, `login_required` when a sign-in would be needed, `interaction_required` when only a second factor would be needed, and `consent_required` when only consent would be needed.

#### Scenario: Session satisfies the request
- **GIVEN** a browser with a session
- **WHEN** it sends a request with `prompt=none`
- **THEN** the client receives a code

#### Scenario: No session
- **GIVEN** a browser with no session
- **WHEN** it sends a request with `prompt=none`
- **THEN** the client receives `error=login_required`

#### Scenario: Session too old
- **GIVEN** a browser with a session
- **WHEN** it sends a request with `prompt=none` and `max_age=0`
- **THEN** the client receives `error=login_required`

#### Scenario: Second factor needed (authorize)
- **GIVEN** a browser with a single-factor session
- **WHEN** it sends a `prompt=none` request to a client whose policy requires MFA, or with `acr_values=mfa`
- **THEN** the client receives `error=interaction_required`

#### Scenario: Consent needed (authorize)
- **GIVEN** a browser with a session and client `web` set to ask for consent, with no consent stored
- **WHEN** it sends a request with `prompt=none`
- **THEN** the client receives `error=consent_required` and no consent is stored

### Requirement: A stored request can be resumed only while it exists
The system SHALL keep an authorization request that is waiting for sign-in for 15 minutes and resume it at `/authorize/resume`. It MUST refuse to resume a request that is unknown, expired, or not an OIDC request.

#### Scenario: Unknown request
- **WHEN** a browser requests `/authorize/resume` with an unknown request identifier
- **THEN** the response is 400 saying the login request expired

#### Scenario: Expired request
- **GIVEN** an authorization request stored more than 15 minutes ago
- **WHEN** the browser requests `/authorize/resume` for it
- **THEN** the response is 400 saying the login request expired

#### Scenario: SAML request at the OIDC resume endpoint
- **GIVEN** a stored SAML request
- **WHEN** a browser requests `/authorize/resume` with its identifier
- **THEN** the response is 400 saying the login request expired

### Requirement: A stored request answers only a registered redirect URI
The system MUST NOT send an answer of a stored authorization request (a code, tokens or an error) to its redirect URI unless, when the answer is sent, the client still exists and that URI is still registered for it, under the same matching rule as the request (a loopback port that matched still matches while its registered URI stays). Otherwise the browser SHALL get a 400 page saying the redirect URI is no longer registered.

#### Scenario: Redirect URI removed while the request waited
- **GIVEN** an authorization request of `web` with `redirect_uri=http://app.test/cb`, waiting for sign-in
- **WHEN** `http://app.test/cb` is removed from `web`'s redirect URIs and `alice` then signs in
- **THEN** the response is 400 saying the redirect URI is no longer registered, and no code is stored for `web`

#### Scenario: Cancel after the redirect URI was removed
- **GIVEN** the same waiting request, after the redirect URI was removed
- **WHEN** the browser cancels the sign-in
- **THEN** the response is 400 and is not a redirect to `http://app.test/cb`

#### Scenario: Redirect URI still registered
- **GIVEN** an authorization request of `web` waiting for sign-in, after another redirect URI was added to `web`
- **WHEN** `alice` signs in
- **THEN** the browser is redirected to `http://app.test/cb` with a `code`

#### Scenario: Loopback redirect URI removed while the request waited
- **GIVEN** an authorization request of `cli` with `redirect_uri=http://127.0.0.1:53817/callback`, waiting for sign-in, matched by the registered `http://127.0.0.1/callback`
- **WHEN** `http://127.0.0.1/callback` is removed from `cli`'s redirect URIs and `alice` then signs in
- **THEN** the response is 400 saying the redirect URI is no longer registered, and no code is stored for `cli`

### Requirement: Clients authenticate at the token endpoint
A confidential client SHALL authenticate with its secret, by HTTP Basic (identifier and secret form-urlencoded) or by `client_id` and `client_secret` in the body. A public client SHALL be identified by `client_id` alone and MUST NOT send a secret. A failed authentication MUST get 401 `invalid_client` with a `WWW-Authenticate: Basic` header.

#### Scenario: Secret in the body
- **WHEN** a confidential client sends `client_id` and the correct `client_secret` in the body
- **THEN** it is authenticated

#### Scenario: Basic credentials with reserved characters
- **GIVEN** a client whose identifier contains a space and whose secret contains `@`, a space and `+`
- **WHEN** it authenticates by Basic with both form-urlencoded
- **THEN** it is authenticated

#### Scenario: Unknown client, no client, empty or wrong secret
- **WHEN** a request names an unknown client, names no client, or gives a confidential client's identifier with an empty or wrong secret
- **THEN** the response is 401 `invalid_client` with a `WWW-Authenticate` header starting with `Basic`

#### Scenario: Public client redeems without a secret
- **GIVEN** a public client holding a code issued to it with PKCE
- **WHEN** it redeems the code with `client_id` and the verifier and no secret
- **THEN** it receives tokens

#### Scenario: Public client sending a secret
- **WHEN** a request names a public client and carries any secret
- **THEN** the response is 401 `invalid_client`

### Requirement: Malformed and unsupported token requests are refused
The system MUST answer a request it cannot parse with 400 `invalid_request`, and a request whose `grant_type` is missing or not one of `authorization_code`, `refresh_token` and `client_credentials` with 400 `unsupported_grant_type`.

#### Scenario: Unparsable request (token)
- **WHEN** a token request cannot be parsed
- **THEN** the response is 400 `invalid_request`

#### Scenario: Password grant or no grant
- **WHEN** an authenticated client sends `grant_type=password` or no `grant_type`
- **THEN** the response is 400 `unsupported_grant_type`

### Requirement: An authorization code is redeemed once by its client
The system SHALL exchange a valid code for tokens when the authenticated client is the one the code was issued to and the `redirect_uri` equals the one in the authorization request. A code MUST be usable once: any redemption attempt by an authenticated client consumes it, successful or not. The `redirect_uri` MAY be omitted only when the authorization request omitted it.

#### Scenario: Successful redemption
- **GIVEN** a code issued to a confidential client for scope `openid profile email offline_access`
- **WHEN** the client redeems it with the matching `redirect_uri`
- **THEN** the response is 200 with `access_token`, `token_type` `Bearer`, `expires_in`, `scope`, `id_token` and `refresh_token`

#### Scenario: Code used twice
- **GIVEN** a code that was redeemed
- **WHEN** the client redeems it again
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Unknown code
- **WHEN** a client redeems a code that was never issued
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Code presented by another client
- **GIVEN** a code issued to one client
- **WHEN** a different authenticated client presents it
- **THEN** the response is 400 `invalid_grant`, and the code no longer works for the right client either

#### Scenario: Failed client authentication does not consume the code
- **GIVEN** a code issued to a client
- **WHEN** it is first presented with a wrong secret and then with the right one
- **THEN** the first response is 401 and the second is 200

#### Scenario: Redirect URI mismatch
- **GIVEN** a code from a request that named a redirect URI
- **WHEN** the client redeems it with a different `redirect_uri` or with none
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Redirect URI omitted on both requests
- **GIVEN** a code from a request that omitted `redirect_uri`
- **WHEN** the client redeems it without `redirect_uri`
- **THEN** the response is 200

#### Scenario: User disabled before redemption
- **GIVEN** a code for a user who has since been disabled
- **WHEN** the client redeems it
- **THEN** the response is 400 `invalid_grant`

### Requirement: PKCE is verified at redemption
When the authorization request carried a `code_challenge`, the system MUST require a `code_verifier` of 43 to 128 characters that matches it: equal to the challenge for method `plain` (the default when no method was given), or whose SHA-256 hash in base64url equals the challenge for `S256`. Otherwise the answer MUST be 400 `invalid_grant`.

#### Scenario: S256
- **GIVEN** a code from a request with an S256 challenge
- **WHEN** the client redeems it with the matching verifier
- **THEN** the response is 200

#### Scenario: Plain is the default method
- **GIVEN** a code from a request with a `code_challenge` and no method
- **WHEN** the client redeems it with a verifier equal to the challenge
- **THEN** the response is 200

#### Scenario: Missing or wrong verifier
- **GIVEN** a code from a request with a `code_challenge`
- **WHEN** the client redeems it without a verifier or with a different one
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Verifier of the wrong length
- **GIVEN** a code from a request whose plain challenge is 42 or 129 characters long
- **WHEN** the client redeems it with the identical verifier
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Plain verifier against an S256 challenge
- **GIVEN** a code from a request that declared `S256` but sent the verifier itself as the challenge
- **WHEN** the client redeems it with that verifier
- **THEN** the response is 400 `invalid_grant`

### Requirement: ID token describes the user and the sign-in
When the granted scope includes `openid`, the response SHALL carry an ID token: a JWT signed with the client's ID token algorithm (RS256 unless set otherwise) with `iss` (the issuer), `sub` (the user's identifier), `aud` and `azp` (the client), `iat`, `exp`, `auth_time`, `amr`, `acr`, `sid` and `at_hash`, plus `nonce` when the authorization request sent one. Without `openid` in the scope there MUST be no ID token.

#### Scenario: Claims after a password sign-in
- **GIVEN** an authorization request with `nonce=n1`
- **WHEN** the user signs in with a password and the client redeems the code
- **THEN** the ID token has `nonce` `n1`, `aud` equal to the client, `iss` equal to the issuer, `acr` `1fa`, `amr` `pwd`, and is within its validity period

#### Scenario: at_hash binds the access token
- **WHEN** a client receives an ID token and an access token together
- **THEN** `at_hash` is the base64url of the left half of the SHA-256 hash of the access token

#### Scenario: Scope without openid
- **GIVEN** an authorization request whose scope does not include `openid`
- **WHEN** the client redeems the code
- **THEN** the response has an access token and no `id_token`

#### Scenario: at_hash with another ID token algorithm
- **GIVEN** ES256 enabled and a client with ID token algorithm `ES256`
- **WHEN** it receives an ID token and an access token together
- **THEN** the ID token has `alg` `ES256` and `at_hash` is still the base64url of the left half of the SHA-256 hash of the access token

### Requirement: User claims follow the granted scope
The system SHALL include the user's custom claims always; `name` and `preferred_username` with scope `profile`; `email` and `email_verified` with scope `email` when the user has an email address; and `groups` with scope `groups` or `profile` when the user has groups.

#### Scenario: Profile, email and groups
- **GIVEN** a user with a name, an email address, a group and a custom claim
- **WHEN** tokens are issued for scope `openid profile email groups`
- **THEN** the ID token carries `email`, the custom claim and the user's profile claims

#### Scenario: Narrower scope drops claims
- **GIVEN** tokens issued for scope `openid email`
- **WHEN** the ID token is read
- **THEN** it has `email` and no `preferred_username`

### Requirement: Access token is a signed JWT for the client
The access token SHALL be a JWT of type `at+jwt`, signed with the access token algorithm of the client it is addressed to (RS256 unless set otherwise), with `iss`, `sub`, `aud` and `client_id` (the client), `iat`, `nbf`, `exp`, `jti`, and `scope` when one was granted. When the granted scope names an API, `aud` SHALL instead be that API and `scope` its scope names. `expires_in` SHALL be the remaining lifetime in seconds, which is `tokens.access_token_ttl` (one hour by default).

#### Scenario: Access token for a user
- **GIVEN** tokens issued to a client for a user with scope `openid profile email`
- **WHEN** the access token is inspected
- **THEN** its `sub` is the user's identifier, `client_id` is the client, `scope` is `openid profile email` and `iss` is the issuer

#### Scenario: Default lifetime
- **GIVEN** no configured `tokens.access_token_ttl`
- **WHEN** a token response is issued
- **THEN** `expires_in` is at most 3600 and close to it

#### Scenario: Access token for an API
- **GIVEN** client `api-b` exposing the API scope `read`
- **WHEN** client `web` is issued tokens for a user with scope `openid api://api-b/read`
- **THEN** the access token's `aud` is `api-b`, `client_id` is `web` and `scope` is `read`

#### Scenario: Scope the API does not expose
- **GIVEN** client `api-b` exposing only `read`
- **WHEN** client `web` asks for tokens with scope `openid api://api-b/write`
- **THEN** no access token is issued and the error is `invalid_scope`

#### Scenario: Default algorithm
- **GIVEN** a client with no algorithm settings
- **WHEN** it is issued tokens
- **THEN** the access token's header has `alg` `RS256` and `typ` `at+jwt`

### Requirement: Refresh tokens rotate and stay within the original grant
Using a refresh token SHALL return new tokens, with a new refresh token while the new scope still includes `offline_access`, and MUST invalidate the old one, whether the request succeeds or not. A `scope` parameter MAY narrow the grant and MUST NOT widen it. Refreshed ID tokens SHALL keep `sub`, `sid` and `auth_time` and carry no `nonce`. A refresh token MUST only work for the client it was issued to and for a user who still exists and is enabled. The Entra profile differs (entra-compatibility).

#### Scenario: Rotation
- **GIVEN** a refresh token
- **WHEN** the client uses it
- **THEN** the response is 200 with a different refresh token, and using the old one again gets 400 `invalid_grant`

#### Scenario: Narrowed scope
- **GIVEN** a refresh token granted for `openid profile email offline_access`
- **WHEN** the client refreshes with `scope=openid email offline_access`
- **THEN** the response has `scope` `openid email offline_access` and a new refresh token, and the ID token has no `nonce` and the same `sub`, `sid` and `auth_time` as the original

#### Scenario: Widened scope
- **GIVEN** a refresh token granted for `openid profile email offline_access`
- **WHEN** the client refreshes with a scope that adds `admin`
- **THEN** the response is 400 `invalid_scope`, and the refresh token no longer works

#### Scenario: Another client's refresh token
- **GIVEN** a refresh token issued to one client
- **WHEN** a different authenticated client uses it
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Unknown refresh token
- **WHEN** a client uses a refresh token that was never issued
- **THEN** the response is 400 `invalid_grant`

#### Scenario: User disabled before refresh
- **GIVEN** a refresh token for a user who has since been disabled
- **WHEN** the client uses it
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Rotation without a profile only
- **GIVEN** Entra tenant ID `T` and a second server without a profile, each with a refresh token of `web` that has been used once
- **WHEN** `web` uses the old refresh token again on each
- **THEN** the Entra server answers 200 and the other 400 `invalid_grant`

### Requirement: Confidential clients can get a token for themselves
With `grant_type=client_credentials` the system SHALL issue a confidential client an access token whose `sub` is the client itself, with the requested `scope` when one is sent, and with no ID token, no refresh token and no user claims. Public clients MUST be refused.

#### Scenario: Client credentials
- **WHEN** a confidential client requests `client_credentials` without a scope
- **THEN** the response is 200 with a `Bearer` access token of type `at+jwt` whose `sub`, `client_id` and `aud` are the client, and with no `id_token`, `refresh_token`, `scope` or `auth_time`

#### Scenario: Requested scope is returned
- **WHEN** a confidential client requests `client_credentials` with `scope=api`
- **THEN** the response and the access token both carry `scope` `api`

#### Scenario: Public client
- **WHEN** a public client requests `client_credentials`
- **THEN** the response is 400 `unauthorized_client`

### Requirement: Password grant in test mode
With `test_mode.password_grant` on, the token endpoint SHALL accept `grant_type=password` with `username`, `password` and optional `scope` from an authenticated client and issue the tokens of a password sign-in. It MUST answer `invalid_grant` with one generic description for bad credentials, `invalid_grant` naming the reason for a disabled user, a needed second factor or missing consent, and `unsupported_grant_type` when the setting is off.

#### Scenario: Password grant
- **GIVEN** the password grant is on
- **WHEN** client `web` requests `grant_type=password` for `alice` with her password and `scope=openid email offline_access`
- **THEN** the response is 200 with an ID token for `alice` with `amr` `["pwd"]` and `acr` `1fa`, an access token and a refresh token

#### Scenario: Wrong credentials
- **GIVEN** the password grant is on
- **WHEN** the password is wrong, the user is unknown, or the user has no password
- **THEN** each response is 400 `invalid_grant` with the same description

#### Scenario: Second factor needed (token)
- **GIVEN** the password grant is on
- **WHEN** it is used for a user with MFA required, for a client with MFA required, or for a user with TOTP and a client whose MFA is optional
- **THEN** the response is 400 `invalid_grant` saying a second factor is required

#### Scenario: Disabled user
- **GIVEN** the password grant is on and a disabled user
- **WHEN** the grant is used with that user's correct password
- **THEN** the response is 400 `invalid_grant` saying the account is disabled

#### Scenario: Grant off
- **GIVEN** the password grant is off
- **WHEN** a client requests `grant_type=password` with correct credentials
- **THEN** the response is 400 `unsupported_grant_type`

#### Scenario: Consent needed (token)
- **GIVEN** the password grant is on and client `web` set to ask for consent
- **WHEN** `web` uses the grant for `alice`, who has not agreed, and again after she has agreed to `openid` in the browser, both with `scope=openid`
- **THEN** the first response is 400 `invalid_grant` saying consent is required, and the second is 200

### Requirement: A refresh token needs offline_access
A token response from the token endpoint SHALL carry a refresh token only when it is issued for a user and its granted scope includes `offline_access`, for every grant and at every profile token path; otherwise it MUST NOT carry one. `offline_access` SHALL be honoured whether or not the authorization request had `prompt=consent`.

#### Scenario: Code without offline_access
- **GIVEN** a code issued to `web` for scope `openid profile email`
- **WHEN** `web` redeems it
- **THEN** the response is 200 with `access_token`, `id_token` and `scope` `openid profile email`, and has no `refresh_token`

#### Scenario: Offline access without prompt=consent
- **GIVEN** client `web`, which does not ask for consent
- **WHEN** `web` sends an authorization request with `scope=openid offline_access` and no `prompt`, `alice` signs in, and `web` redeems the code
- **THEN** the response has a `refresh_token` that the token endpoint accepts for `web`

#### Scenario: Narrowing away offline_access
- **GIVEN** a refresh token granted for `openid email offline_access`
- **WHEN** the client refreshes with `scope=openid email`
- **THEN** the response is 200 with `scope` `openid email`, an access token and an ID token, and no `refresh_token`, and the refresh token used gets 400 `invalid_grant` afterwards

#### Scenario: Password grant without offline_access
- **GIVEN** the password grant is on
- **WHEN** client `web` requests `grant_type=password` for `alice` with her password and `scope=openid email`
- **THEN** the response is 200 with an ID token and an access token, and has no `refresh_token`

#### Scenario: Device code without offline_access
- **GIVEN** the device flow on and a device code for public client `cli` with `scope=openid profile`
- **WHEN** `alice` chooses Allow and `cli` polls after the interval
- **THEN** the response is 200 with an ID token and an access token, and has no `refresh_token`

#### Scenario: Client credentials with offline_access
- **WHEN** a confidential client requests `client_credentials` with `scope=offline_access`
- **THEN** the response is 200 with an access token and has no `refresh_token`

#### Scenario: Through the tenant token endpoint
- **GIVEN** Entra tenant ID `T`
- **WHEN** `web` runs the code flow through `/T/oauth2/v2.0/authorize` and `/T/oauth2/v2.0/token` once with `scope=openid profile offline_access` and once with `scope=openid profile`
- **THEN** the first response has a `refresh_token` that `/T/oauth2/v2.0/token` accepts, and the second has none

### Requirement: Disabling or deleting a user ends its refresh tokens
While a user is disabled or deleted, every refresh token issued to that user MUST be refused. A deleted user's refresh tokens MUST NOT work again. When a disabled user is enabled again, they MUST stay refused (400 `invalid_grant`) without an emulation profile and under the Cognito and Firebase profiles, and SHALL work again under the Entra, Okta, Auth0 and Google profiles, as with those providers. Other users' tokens MUST keep working.

#### Scenario: Re-enabled user
- **GIVEN** no emulation profile and a refresh token of `web` for `alice`, after which an administrator disables `alice` and then enables her again
- **WHEN** `web` uses the refresh token
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Disabled and re-enabled through the test API
- **GIVEN** no emulation profile and a refresh token of `web` for `alice`, after which the test API sets `disabled` `true` and then `false` for `alice`
- **WHEN** `web` uses the refresh token
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Re-enabled user under each profile
- **GIVEN** a refresh token of `web` for `alice` under each emulation profile, after which the test API disables and enables `alice` again
- **WHEN** `web` uses the refresh token at `/token`
- **THEN** the response is 200 under the Entra, Okta, Auth0 and Google profiles, and 400 `invalid_grant` without a profile and under the Cognito and Firebase profiles

#### Scenario: Deleted user
- **GIVEN** a refresh token of `web` for `alice`, after which `alice` is deleted through the administrator pages or the test API
- **WHEN** `web` uses the refresh token
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Other users keep their tokens
- **GIVEN** refresh tokens of `web` for `alice` and for `bob`
- **WHEN** an administrator disables `alice` and `web` uses `bob`'s refresh token
- **THEN** the response is 200

### Requirement: Revoking a user's sessions ends their refresh tokens for good
A refresh token revoked when an administrator or the test API revoked all of its user's sessions MUST be refused with 400 `invalid_grant` under every emulation profile, whatever happens to the user afterwards, with `AADSTS50173` at the Entra token paths and `TOKEN_EXPIRED` at the Firebase Secure Token path. Other users' refresh tokens MUST keep working.

#### Scenario: Revoked under each profile
- **GIVEN** a refresh token of `web` for `alice` under each emulation profile
- **WHEN** the test API revokes `alice`'s sessions, disables her, enables her again, and `web` uses the refresh token at `/token`
- **THEN** the response is 400 `invalid_grant` under every profile

#### Scenario: Entra error code
- **GIVEN** Entra tenant ID `T` and a refresh token of `web` for `alice`
- **WHEN** the test API revokes `alice`'s sessions and `web` uses the token at `/T/oauth2/v2.0/token`
- **THEN** the response is 400 `invalid_grant` with `error_codes` `[50173]`

#### Scenario: Firebase Secure Token path
- **GIVEN** the Firebase profile with toolkit client `web` and a `refreshToken` from `alice`'s sign-in
- **WHEN** the test API revokes `alice`'s sessions and the refresh token is posted to the Secure Token path
- **THEN** the answer is 400 with `error.message` `TOKEN_EXPIRED`

#### Scenario: Other users keep their tokens
- **GIVEN** refresh tokens of `web` for `alice` and for `bob`
- **WHEN** the test API revokes `alice`'s sessions and `web` uses `bob`'s refresh token
- **THEN** the response is 200

### Requirement: A revocation is not undone by a token request in flight
A revocation of a user's refresh tokens (all of the user's sessions revoked, the user disabled or deleted, the user's consent to the app withdrawn, or a password change under a profile that revokes on it) MUST also cover the refresh token and opaque access token of a token request that is being answered at that moment: either the request finishes first and its new tokens are revoked with the others, or the request sees the revocation and is refused.

#### Scenario: Refresh while all sessions are revoked
- **GIVEN** a refresh token of `web` for `alice` with `offline_access`
- **WHEN** `web` uses it at `/token`, and all of `alice`'s sessions are revoked after the old refresh token was taken but before the new one is stored
- **THEN** the refresh answers 200 with a new refresh token, and that new refresh token is refused with 400 `invalid_grant`

#### Scenario: Refresh while consent is withdrawn
- **GIVEN** `web` asking for consent, `alice` having agreed to `openid offline_access`, and a refresh token of `web` for her
- **WHEN** `web` uses it at `/token`, and `alice` removes her consent to `web` on her account page while the refresh is between taking the old token and storing the new one
- **THEN** the new refresh token is refused with 400 `invalid_grant`

#### Scenario: Revocation with nothing in flight
- **GIVEN** a refresh token of `web` for `alice`
- **WHEN** all of `alice`'s sessions are revoked and `web` then uses it
- **THEN** the response is 400 `invalid_grant`

### Requirement: Userinfo requires a bearer access token
The system SHALL accept the access token in an `Authorization: Bearer` header, with the scheme matched case-insensitively, or in the `access_token` field of a POST body, and a DPoP-bound access token in an `Authorization: DPoP` header with a `DPoP` proof. A request without a token MUST get 401 `invalid_request` with a `WWW-Authenticate` header whose first challenge is `Bearer` and which also offers `DPoP` with its algorithms.

#### Scenario: Token in the header
- **GIVEN** an access token issued for a user
- **WHEN** a client requests `GET /userinfo` with `Authorization: Bearer <token>` or `authorization: bearer <token>`
- **THEN** the response is 200 with the user's claims

#### Scenario: Token in a POST body
- **GIVEN** an access token issued for a user
- **WHEN** a client posts `access_token=<token>` to `/userinfo`
- **THEN** the response is 200 with the user's claims

#### Scenario: No token
- **WHEN** a client requests `GET /userinfo` with no token, or with Basic credentials
- **THEN** the response is 401 `invalid_request` with the header `WWW-Authenticate: Bearer`

#### Scenario: DPoP scheme
- **GIVEN** an access token bound to key `K`
- **WHEN** a client requests `GET /userinfo` with `Authorization: dpop <token>` and a valid proof of `K`
- **THEN** the response is 200 with the user's claims

#### Scenario: DPoP challenge offered
- **WHEN** a client requests `GET /userinfo` with no token
- **THEN** the response is 401 `invalid_request`, the first `WWW-Authenticate` value is `Bearer`, and another `WWW-Authenticate` value is `DPoP algs="RS256 PS256 ES256 RS384 RS512 ES384 EdDSA"`

### Requirement: Only valid access tokens of active users are accepted
The system MUST answer 401 `invalid_token`, with a `WWW-Authenticate` header carrying `error="invalid_token"`, when the token is not a JWT signed by this provider, is not an access token, is outside its validity period, names another issuer, or belongs to no enabled user.

#### Scenario: Garbage token
- **WHEN** a client presents a string that is not a JWT
- **THEN** the response is 401 `invalid_token` and `WWW-Authenticate` carries `error="invalid_token"`

#### Scenario: ID token as bearer
- **WHEN** a client presents an ID token
- **THEN** the response is 401 `invalid_token`

#### Scenario: Expired, tampered or wrong-issuer token
- **WHEN** a client presents an access token that is expired, whose signature does not verify, or whose issuer is not this provider
- **THEN** the response is 401 `invalid_token`

#### Scenario: Client-credentials token
- **WHEN** a client presents an access token it obtained with `client_credentials`
- **THEN** the response is 401 `invalid_token`

#### Scenario: Disabled or deleted user
- **GIVEN** a valid access token for a user who has since been disabled or deleted
- **WHEN** a client presents it
- **THEN** the response is 401 `invalid_token`

### Requirement: Userinfo claims follow the token's scope
The response SHALL carry `sub` and the user's custom claims always, and the profile, email and group claims under the same scope rules as the ID token.

#### Scenario: Full scope
- **GIVEN** an access token with scope `openid profile email groups`
- **WHEN** a client requests userinfo
- **THEN** the response has `sub`, `preferred_username`, `name`, `email`, `email_verified` `true`, `groups` and the custom claims

#### Scenario: openid only
- **GIVEN** an access token with scope `openid`
- **WHEN** a client requests userinfo
- **THEN** the response has `sub` and the custom claims, and no `name`, `email` or `groups`

### Requirement: Introspection and revocation require client authentication
The system MUST authenticate the client at `/introspect` and `/revoke` the same way as at the token endpoint, answering 401 `invalid_client` on failure and 400 `invalid_request` for a request it cannot parse.

#### Scenario: No or wrong credentials
- **WHEN** a request to `/introspect` or `/revoke` carries no client credentials or a wrong secret
- **THEN** the response is 401 `invalid_client`

#### Scenario: Unparsable request (introspection and revocation)
- **WHEN** a request to `/introspect` or `/revoke` cannot be parsed
- **THEN** the response is 400 `invalid_request`

### Requirement: Introspection reports active tokens with their details
For a valid access token the system SHALL answer `active` `true`, `token_type` `access_token` and the token's claims. For a live refresh token it SHALL answer `active` `true`, `token_type` `refresh_token`, `client_id`, `sub` and `scope`.

#### Scenario: Access token
- **GIVEN** an access token for a user with scope `openid profile email`
- **WHEN** a client introspects it
- **THEN** the response has `active` `true`, `token_type` `access_token`, `sub` the user, `client_id` the client, that `scope`, and `iss` the issuer

#### Scenario: Refresh token
- **GIVEN** a live refresh token
- **WHEN** a client introspects it
- **THEN** the response has `active` `true`, `token_type` `refresh_token`, `sub` the user and `client_id` the client

### Requirement: Anything else is reported inactive and nothing more
For a token that is unknown, empty, not an access token, tampered with, expired or revoked, a refresh token or opaque access token whose user is disabled or deleted, a refresh token that ended when its user was disabled, or a refresh token or opaque access token ended when all of its user's sessions were revoked, the system MUST answer 200 with `active` `false` and no other member.

#### Scenario: Unknown, empty, tampered or ID token
- **WHEN** a client introspects a garbage string, an empty token, an access token with a broken signature, or an ID token
- **THEN** the response is 200 with exactly `{"active": false}`

#### Scenario: Expired access token
- **WHEN** a client introspects an access token past its expiry
- **THEN** the response has `active` `false`

#### Scenario: Refresh token of a disabled or deleted user
- **GIVEN** no emulation profile and a refresh token of `web` for `alice`
- **WHEN** `alice` is disabled, then enabled again, then deleted, and `web` introspects the refresh token after each step
- **THEN** each response is 200 with exactly `{"active": false}`

#### Scenario: Refresh token of a disabled user under a profile that keeps it
- **GIVEN** a refresh token of `web` for `alice` under each emulation profile
- **WHEN** `alice` is disabled and `web` introspects it, and again after `alice` is enabled
- **THEN** the first answer is exactly `{"active": false}` under every profile, and the second has `active` `true` under the Entra, Okta, Auth0 and Google profiles and is exactly `{"active": false}` otherwise

#### Scenario: Opaque access token of a disabled user
- **GIVEN** the Google profile and an opaque access token of `web` for `alice`
- **WHEN** `alice` is disabled and `web` introspects the access token, and again after `alice` is enabled
- **THEN** both responses are 200 with exactly `{"active": false}`

#### Scenario: Tokens of a user whose sessions were revoked
- **GIVEN** the Google profile and a refresh token and an opaque access token of `web` for `alice`
- **WHEN** the test API revokes `alice`'s sessions and `web` introspects both tokens, and again after `alice` is disabled and enabled
- **THEN** every response is 200 with exactly `{"active": false}`

#### Scenario: Under a profile that keeps a re-enabled user's refresh tokens
- **GIVEN** the Entra profile and a refresh token of `web` for `alice`
- **WHEN** the test API revokes `alice`'s sessions and `web` introspects the refresh token
- **THEN** the response is 200 with exactly `{"active": false}`

### Requirement: A client can revoke its own refresh tokens
The system SHALL invalidate a refresh token when the client it was issued to revokes it. Revocation MUST always answer 200, also for unknown tokens, tokens of another client and access tokens, and in those cases MUST change nothing. Access tokens are not revocable; they expire on their own.

#### Scenario: Owner revokes
- **GIVEN** a live refresh token
- **WHEN** its client revokes it
- **THEN** the response is 200, introspection reports it inactive, and using it at the token endpoint gets 400 `invalid_grant`

#### Scenario: Another client revokes
- **GIVEN** a live refresh token of one client
- **WHEN** a different authenticated client revokes it
- **THEN** the response is 200 and the token is still active

#### Scenario: Unknown token
- **WHEN** a client revokes a token that does not exist
- **THEN** the response is 200

#### Scenario: Access token
- **GIVEN** a valid access token
- **WHEN** its client revokes it
- **THEN** the response is 200 and introspection still reports the token active

### Requirement: Access tokens of disabled or deleted users are inactive
Introspection MUST answer 200 with exactly `{"active": false}` for an access token, JWT or opaque, whose user is disabled or no longer exists, as userinfo refuses such a token. An access token issued to an app for itself has no user and SHALL be answered as before.

#### Scenario: JWT access token of a disabled user
- **GIVEN** a JWT access token of `web` for `alice`
- **WHEN** `alice` is disabled and `web` introspects the token, and again after `alice` is enabled
- **THEN** the first response is 200 with exactly `{"active": false}` and the second has `active` `true`

#### Scenario: JWT access token of a deleted user
- **GIVEN** a JWT access token of `web` for `alice`
- **WHEN** `alice` is deleted and `web` introspects the token
- **THEN** the response is 200 with exactly `{"active": false}`

#### Scenario: Token issued to an app
- **GIVEN** an access token of `web` from the client credentials grant
- **WHEN** `web` introspects it
- **THEN** the response has `active` `true`

### Requirement: Implicit and hybrid response types are allowed per client
The authorization endpoint SHALL accept `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`, words in any order, only from a client that allows them: a type returning an ID token from the endpoint needs "allow ID tokens", one returning an access token needs "allow access tokens". Otherwise the client MUST receive `unauthorized_client` and no token. `token` alone and `none` MUST get `unsupported_response_type`.

#### Scenario: Hybrid flow allowed
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** it sends an authorization request with `response_type=id_token code`, a `nonce` and scope `openid`, and the user signs in
- **THEN** the browser is redirected to the redirect URI with a `code` and an `id_token` in the fragment

#### Scenario: Client not allowed (implicit and hybrid)
- **GIVEN** client `web` with both switches off
- **WHEN** it sends an authorization request with `response_type=id_token` and a `nonce`
- **THEN** the redirect carries `error=unauthorized_client` in the fragment and no `id_token`, and no sign-in page is shown

#### Scenario: Only ID tokens allowed
- **GIVEN** client `spa` with "allow ID tokens" on and "allow access tokens" off
- **WHEN** it sends a request with `response_type=id_token token` and a `nonce`
- **THEN** the redirect carries `error=unauthorized_client` and no token

#### Scenario: Token alone
- **GIVEN** client `spa` with both switches on
- **WHEN** it sends a request with `response_type=token`
- **THEN** the client receives `error=unsupported_response_type`

### Requirement: Responses go in the fragment by default
The system SHALL deliver the response, errors included, in the redirect URI's fragment for every response type other than `code`, and for any type with `response_mode=fragment`. It MUST refuse `response_mode=query` for a type other than `code` with `invalid_request` in the fragment. `response_mode=form_post` SHALL post the same parameters.

#### Scenario: Tokens in the fragment
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** a signed-in browser sends a request with `response_type=id_token`, `nonce=n1` and `state=s1`
- **THEN** the response is a 303 whose `Location` is the redirect URI with its query unchanged and a fragment holding `id_token`, `state=s1` and `iss`

#### Scenario: Code in the fragment
- **WHEN** a signed-in browser sends a request with `response_type=code` and `response_mode=fragment`
- **THEN** the `code`, `state` and `iss` are in the fragment of the `Location`, not in its query, and the code is redeemable

#### Scenario: Query refused for tokens
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** it sends a request with `response_type=id_token`, a `nonce` and `response_mode=query`
- **THEN** the redirect carries `error=invalid_request` in the fragment, and the `Location` holds no `id_token` anywhere

#### Scenario: Tokens by form post
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** a signed-in browser sends a request with `response_type=code id_token`, a `nonce` and `response_mode=form_post`
- **THEN** the response is a 200 page with a form posting `code`, `id_token`, `state` and `iss` to the redirect URI

#### Scenario: Error in the fragment
- **GIVEN** client `spa` with "allow ID tokens" on and a browser with no session
- **WHEN** it sends a request with `response_type=id_token`, a `nonce` and `prompt=none`
- **THEN** the redirect carries `error=login_required` in the fragment

### Requirement: An ID token response needs a nonce and the openid scope
A request whose response type includes `id_token` MUST carry a non-empty `nonce` and the `openid` scope; otherwise the client SHALL receive `invalid_request` in the fragment and no token. The ID token SHALL carry the request's `nonce`.

#### Scenario: Nonce returned
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** a signed-in browser sends a request with `response_type=id_token` and `nonce=n1`
- **THEN** the ID token in the fragment has `nonce` `n1`

#### Scenario: Missing nonce
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** it sends a request with `response_type=id_token` and no `nonce`
- **THEN** the redirect carries `error=invalid_request` in the fragment and no `id_token`

#### Scenario: Missing openid scope
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** it sends a request with `response_type=code id_token`, a `nonce` and `scope=profile`
- **THEN** the redirect carries `error=invalid_request` in the fragment and no `code` or `id_token`

### Requirement: ID tokens from the authorization endpoint bind the other values
An ID token returned from the authorization endpoint SHALL carry the claims of an ID token from the token endpoint for the same sign-in and scope, plus `at_hash` when an access token is returned with it and `c_hash` when a code is: the base64url of the left half of the SHA-256 hash of that value. It MUST NOT carry `at_hash` or `c_hash` for a value not returned.

#### Scenario: Hashes in a hybrid response
- **GIVEN** client `spa` with both switches on
- **WHEN** a signed-in browser sends a request with `response_type=code id_token token`, `nonce=n1` and scope `openid email`
- **THEN** the ID token verifies with the published key, its `c_hash` and `at_hash` match the returned code and access token, and it has `aud` `spa`, `iss` equal to the issuer, `nonce` `n1`, the user's `sub` and `email`

#### Scenario: ID token alone
- **GIVEN** client `spa` with "allow ID tokens" on
- **WHEN** a signed-in browser sends a request with `response_type=id_token`, a `nonce` and scope `openid profile`
- **THEN** the ID token has `preferred_username` and neither `at_hash` nor `c_hash`

#### Scenario: No ID token for code token
- **GIVEN** client `spa` with "allow access tokens" on
- **WHEN** a signed-in browser sends a request with `response_type=code token` and scope `openid`
- **THEN** the fragment holds a `code` and an `access_token` and no `id_token`

### Requirement: Access tokens from the authorization endpoint
An access token returned from the authorization endpoint SHALL be the same kind of JWT the token endpoint issues for that sign-in and scope, returned with `token_type` `Bearer`, `expires_in` and `scope`, and SHALL be accepted by the userinfo endpoint. The authorization endpoint MUST NOT return a refresh token.

#### Scenario: Access token works at userinfo
- **GIVEN** client `spa` with both switches on
- **WHEN** a signed-in browser sends a request with `response_type=id_token token`, a `nonce` and scope `openid email`, and the app calls `/userinfo` with the access token
- **THEN** the fragment holds `token_type=Bearer`, a positive `expires_in` and `scope`, and userinfo answers 200 with the user's `email`

#### Scenario: No refresh token
- **GIVEN** client `spa` with both switches on
- **WHEN** a signed-in browser sends a request with `response_type=code id_token token`, a `nonce` and scope `openid offline_access`
- **THEN** the fragment holds no `refresh_token`

### Requirement: A hybrid code is redeemed like any code
A code returned by a hybrid response SHALL be redeemable once at the token endpoint by its client, with the same checks as a code from the code flow. The ID token from the redemption SHALL carry the request's `nonce` and the same `sub` as the ID token from the authorization endpoint.

#### Scenario: Hybrid code redeemed
- **GIVEN** a `code` and an `id_token` from a `code id_token` response with `nonce=n1`
- **WHEN** the client redeems the code with the matching `redirect_uri`
- **THEN** the response is 200 with an ID token whose `nonce` is `n1` and whose `sub` equals the first ID token's

#### Scenario: Hybrid code used twice
- **GIVEN** a hybrid `code` that was redeemed
- **WHEN** the client redeems it again
- **THEN** the response is 400 `invalid_grant`

### Requirement: Implicit and hybrid requests follow the usual sign-in rules
An implicit or hybrid request SHALL go through the same sign-in, second factor, `prompt`, `max_age`, `acr_values` and consent handling as a code request, and the outcome, success or error, SHALL be delivered in the request's response mode.

#### Scenario: MFA requested
- **GIVEN** client `spa` with "allow ID tokens" on and user `bob` with TOTP
- **WHEN** a browser sends a request with `response_type=id_token`, a `nonce` and `acr_values=mfa`, and `bob` signs in with password and TOTP
- **THEN** the ID token in the fragment has `acr` `mfa`

#### Scenario: Consent declined (implicit and hybrid)
- **GIVEN** client `spa` with "allow ID tokens" on and set to ask for consent
- **WHEN** a signed-in browser sends a request with `response_type=id_token` and a `nonce`, and the user declines
- **THEN** the redirect carries `error=access_denied` in the fragment and no `id_token`

### Requirement: Faults apply to tokens from the authorization endpoint
A client's fault SHALL break ID and access tokens returned from the authorization endpoint in exactly the way it breaks tokens from the token endpoint; everything else about them MUST stay correct.

#### Scenario: No fault
- **GIVEN** client `spa` with both switches on and no fault
- **WHEN** it receives tokens from an `id_token token` response
- **THEN** both tokens verify with the published key and have the right issuer, audience, nonce and lifetime

#### Scenario: Each fault
- **GIVEN** client `spa` with both switches on
- **WHEN** it receives tokens from an `id_token token` response under each of `expired`, `wrong_audience`, `wrong_issuer`, `bad_signature`, `missing_nonce` and `wrong_nonce`
- **THEN** the tokens deviate exactly as the fault-injection capability describes for that fault, and in no other way

### Requirement: The wrong_hash fault breaks token hashes
Under the `wrong_hash` fault the system SHALL put an `at_hash` and a `c_hash` that do not match the returned access token and code in every ID token the client receives, from either endpoint, while the signature still verifies and every other claim stays correct.

#### Scenario: Wrong hashes from the authorization endpoint
- **GIVEN** client `spa` with both switches on and the `wrong_hash` fault
- **WHEN** it receives a `code id_token token` response
- **THEN** the ID token verifies with the published key, and neither its `c_hash` nor its `at_hash` matches the returned code and access token

#### Scenario: Wrong at_hash from the token endpoint
- **GIVEN** client `web` with the `wrong_hash` fault
- **WHEN** it redeems a code from a code-flow request
- **THEN** the ID token verifies and its `at_hash` does not match the returned access token

### Requirement: The switches are set in the configuration or the admin UI
Every client SHALL have the settings "allow ID tokens" and "allow access tokens", off unless set by `implicit_id_token` and `implicit_access_token` in the client's configuration entry or on the admin client form. They SHALL be seeded like the client's other settings, and a non-boolean value MUST fail loading with an error naming the field.

#### Scenario: Set in the configuration
- **GIVEN** a configuration where client `spa` has `"implicit_id_token": true`
- **WHEN** the server starts and `spa` sends a request with `response_type=id_token` and a `nonce`
- **THEN** the request proceeds to sign-in

#### Scenario: Set in the admin UI
- **GIVEN** client `web` with both switches off
- **WHEN** an administrator turns on "Allow ID tokens" and "Allow access tokens" and saves
- **THEN** the settings are stored, and a request from `web` with `response_type=id_token token` and a `nonce` proceeds to sign-in

#### Scenario: Invalid value
- **GIVEN** a configuration where a client has `"implicit_access_token": "yes"`
- **WHEN** it is loaded
- **THEN** loading fails with an error naming `implicit_access_token`

### Requirement: Registered clients can opt in
With registration enabled, an app SHALL be able to register implicit and hybrid `response_types` together with the `implicit` grant type, which turns on the switches those types need, and the registration response SHALL return them. A type other than `code` without the `implicit` grant, `implicit` without such a type, a type with `code` without `authorization_code`, or an unsupported type MUST give 400 `invalid_client_metadata`.

#### Scenario: Hybrid client registered
- **GIVEN** registration is enabled
- **WHEN** an app registers with `response_types` `["code id_token"]` and `grant_types` `["authorization_code","implicit"]`
- **THEN** the answer is 201 returning those values, a `code id_token` request from the client proceeds to sign-in, and an `id_token token` request gets `unauthorized_client`

#### Scenario: Inconsistent metadata
- **GIVEN** registration is enabled
- **WHEN** an app registers `["id_token"]` with only `authorization_code`, `["code"]` with `implicit`, `["code id_token"]` with only `implicit`, or `["token"]` with `implicit`
- **THEN** each answer is 400 `invalid_client_metadata` and no client is created

### Requirement: Consent is asked before a code is issued
For a client that asks for consent, after the user has signed in as the request demands, the system SHALL show a consent page naming the app and describing each requested scope, unless the user's stored consent covers all requested scopes. Allow MUST store the consent and continue to the code; Decline MUST send `error=access_denied` with the `state` and `iss` to the redirect URI. Both MUST require the session's CSRF token.

#### Scenario: Consent given
- **GIVEN** client `web` set to ask for consent and a browser signed in as `alice` with no consent stored
- **WHEN** the browser sends an authorization request with `scope=openid email` and `state=s1`, and `alice` chooses Allow
- **THEN** the consent page named the app and listed "Sign you in" and "Your email address", the client receives a code with `state=s1`, and `alice` has a stored consent for `web` with `openid` and `email`

#### Scenario: Consent declined (consent)
- **GIVEN** client `web` set to ask for consent and a signed-in browser
- **WHEN** the user chooses Decline on the consent page
- **THEN** the browser is redirected to the redirect URI with `error=access_denied`, the request's `state` and `iss`, and no consent is stored

#### Scenario: Missing CSRF token
- **GIVEN** a consent page shown for client `web`
- **WHEN** Allow is posted without the CSRF token or with another session's token
- **THEN** the response is 403, no code is issued and no consent is stored

#### Scenario: Client without consent
- **GIVEN** client `web` not set to ask for consent and a signed-in browser
- **WHEN** it sends an authorization request
- **THEN** the client receives a code without a consent page

### Requirement: Consent is remembered per scope
A stored consent SHALL cover the scopes agreed to. A request whose scopes are all covered MUST NOT show the consent page unless it has `prompt=consent`; a request with a scope not covered MUST show it, and Allow MUST record the answer for each scope shown: the granted scopes are added to the stored consent, the unchecked ones are removed from it, and scopes not shown are kept.

#### Scenario: Covered scopes
- **GIVEN** `alice` has agreed to `openid email` for `web`
- **WHEN** the browser sends a request with `scope=openid`
- **THEN** the client receives a code without a consent page

#### Scenario: New scope
- **GIVEN** `alice` has agreed to `openid` for `web`
- **WHEN** the browser sends a request with `scope=openid profile` and `alice` chooses Allow
- **THEN** the consent page was shown, and the stored consent covers `openid` and `profile`

#### Scenario: prompt=consent
- **GIVEN** `alice` has agreed to `openid` for `web`
- **WHEN** the browser sends a request with `scope=openid` and `prompt=consent`
- **THEN** the consent page is shown

#### Scenario: Unchecked scope removed
- **GIVEN** `alice` has agreed to `openid email groups` for `web`
- **WHEN** the browser sends a request with `scope=openid email profile` and `prompt=consent`, and `alice` unchecks `email` and chooses Allow
- **THEN** the stored consent covers exactly `openid`, `groups` and `profile`

#### Scenario: Declined scope asked again
- **GIVEN** `alice` allowed `openid` and unchecked `email` for `web`
- **WHEN** `web` sends another request with `scope=openid email`
- **THEN** the consent page is shown again

### Requirement: Users can withdraw consent
The account page SHALL list the apps the user has agreed to, with the scopes and date, and let the user remove a consent with the CSRF token. Removing it MUST revoke that app's refresh tokens for the user, and the app's next request MUST ask again. Deleting a client MUST remove every user's consent to it.

#### Scenario: Consent withdrawn
- **GIVEN** `alice` has agreed to `openid offline_access` for `web`, and `web` holds a refresh token for her
- **WHEN** `alice` removes the consent on her account page
- **THEN** the account page no longer lists `web`, the refresh token is refused, and `web`'s next authorization request shows the consent page

#### Scenario: Withdrawal without CSRF token
- **GIVEN** `alice` has agreed to `openid` for `web`
- **WHEN** the removal is posted without the CSRF token
- **THEN** the response is 403 and the consent is kept

#### Scenario: Client deleted
- **GIVEN** `alice` has agreed to `openid` for a client created in the admin UI
- **WHEN** an administrator deletes the client
- **THEN** `alice` has no stored consent for it

### Requirement: Registered clients ask for consent
A client that registered itself SHALL ask for consent from creation, and an administrator SHALL be able to turn that off. A token from the test API MUST NOT need consent.

#### Scenario: Registered client asks
- **GIVEN** registration is enabled and a client registered through it
- **WHEN** a signed-in user starts an authorization request for it
- **THEN** the consent page is shown

#### Scenario: Test API skips consent
- **GIVEN** the test API on and client `web` set to ask for consent
- **WHEN** a test asks the test API for a token for `web` and `alice`, who has not agreed
- **THEN** the response is 200 with tokens

### Requirement: Users choose which scopes to allow
The consent page SHALL show a checked checkbox for every requested scope except `openid`, which is shown without one. Allow MUST grant `openid` when it was requested plus the checked scopes that were requested; posted scopes that were not requested MUST be ignored. A form posted without the page's scope choice field MUST grant every requested scope.

#### Scenario: Page with choices
- **GIVEN** client `web` set to ask for consent and `alice` with no consent stored
- **WHEN** the browser sends a request with `scope=openid profile email`
- **THEN** the consent page lists "Sign you in" without a checkbox, and checked checkboxes for `profile` and `email`

#### Scenario: Some scopes allowed
- **GIVEN** the consent page for `web` with `scope=openid profile email` and `state=s1`
- **WHEN** `alice` unchecks `email` and chooses Allow, and `web` redeems the code
- **THEN** the client receives a code with `state=s1`, the token response's `scope` is `openid profile`, the ID token has `preferred_username` and no `email`, and the stored consent covers `openid` and `profile` only

#### Scenario: Tampered form
- **GIVEN** the consent page for `web` with `scope=openid email`
- **WHEN** Allow is posted with the CSRF token, the scope choice field and `scope` values `email` and `groups`
- **THEN** the token response's `scope` is `openid email`, and the stored consent has no `groups`

#### Scenario: Older form without a choice
- **GIVEN** the consent page for `web` with `scope=openid profile email`
- **WHEN** Allow is posted with only the CSRF token, the request ID and `decision=allow`
- **THEN** the token response's `scope` is `openid profile email`

#### Scenario: Missing CSRF token with a choice
- **GIVEN** the consent page for `web` with `scope=openid email`
- **WHEN** Allow is posted with the scope choice field and `scope=email` but without the CSRF token
- **THEN** the response is 403, no code is issued and no consent is stored

### Requirement: The client receives only the granted scope
After a partial Allow, the authorization code, the token response's `scope`, the ID token's and userinfo's claims, the access token's `scope` and audience, and the refresh token SHALL all follow the granted scope. A refresh token SHALL be issued only when `offline_access` is granted, so unchecking it MUST withhold the refresh token. A refresh MUST NOT widen the granted scope.

#### Scenario: API scope not granted
- **GIVEN** client `api-b` exposing `read` and `write`, and client `web` set to ask for consent
- **WHEN** `web` sends a request with `scope=openid api://api-b/read api://api-b/write` and `alice` unchecks `api://api-b/write` and chooses Allow
- **THEN** the access token has `aud` `api-b` and `scope` `read`, and the token response's `scope` is `openid api://api-b/read`

#### Scenario: No API scope left
- **GIVEN** client `api-b` exposing `read`, and client `web` set to ask for consent
- **WHEN** `web` sends a request with `scope=openid api://api-b/read` and `alice` unchecks the API scope and chooses Allow
- **THEN** the access token has `aud` `web` and the token response's `scope` is `openid`

#### Scenario: Refresh stays within the granted scope
- **GIVEN** a refresh token from a partial Allow that granted `openid profile offline_access` out of `openid profile email offline_access`
- **WHEN** the client refreshes with `scope=openid email`
- **THEN** the response is 400 `invalid_scope`

#### Scenario: Offline access unchecked
- **GIVEN** client `web` set to ask for consent
- **WHEN** `web` sends a request with `scope=openid profile offline_access`, `alice` unchecks `offline_access` and chooses Allow, and `web` redeems the code
- **THEN** the token response is 200 with `scope` `openid profile` and no `refresh_token`, and the stored consent covers `openid` and `profile` only

### Requirement: Allowing nothing is declining
When Allow grants no scope, because `openid` was not requested and every checkbox was unchecked, the system SHALL answer as for Decline and MUST NOT store a consent.

#### Scenario: Nothing allowed
- **GIVEN** the consent page for `web` with `scope=profile email` and `state=s1`
- **WHEN** `alice` unchecks both and chooses Allow
- **THEN** the browser is redirected to the redirect URI with `error=access_denied`, `state=s1` and `iss`, and no consent is stored

#### Scenario: Only openid allowed
- **GIVEN** the consent page for `web` with `scope=openid email`
- **WHEN** `alice` unchecks `email` and chooses Allow
- **THEN** the client receives a code and the token response's `scope` is `openid`

### Requirement: The device confirmation page offers the same choice
For a client that asks for consent, the device confirmation page SHALL offer the same choice as the consent page, and the device's tokens SHALL carry the granted scope; granting nothing MUST deny the code.

#### Scenario: Device with some scopes
- **GIVEN** client `cli` set to ask for consent and a device code with `scope=openid email offline_access`
- **WHEN** `alice` unchecks `email` on the confirmation page and chooses Allow, and `cli` polls
- **THEN** the token response's `scope` is `openid offline_access`, and the stored consent covers `openid` and `offline_access` only

#### Scenario: Device with nothing allowed
- **GIVEN** client `cli` set to ask for consent and a device code with `scope=profile`
- **WHEN** `alice` unchecks `profile` and chooses Allow, and `cli` polls
- **THEN** the response is 400 `access_denied`

### Requirement: Grants without a page need every scope agreed to
The password grant and token exchange MUST NOT narrow the scope themselves: when the client asks for consent and any requested scope is not in the stored consent, they SHALL refuse as today, even if other requested scopes are agreed to.

#### Scenario: Password grant after a partial consent
- **GIVEN** the password grant on, and `alice` allowed `openid` and unchecked `email` for `web`, which asks for consent
- **WHEN** `web` uses the grant for `alice` with `scope=openid email`, and again with `scope=openid`
- **THEN** the first response is 400 `invalid_grant` saying consent is required, and the second is 200 with `scope` `openid`

#### Scenario: Token exchange after a partial consent
- **GIVEN** `api-a` allowed to exchange and set to ask for consent, and `alice` allowed `api://api-b/read` and unchecked `api://api-b/write` for `api-a`
- **WHEN** `api-a` exchanges her token for `api://api-b/read api://api-b/write`
- **THEN** the response is 400 `invalid_grant` with `suberror` `consent_required`

### Requirement: Withdrawing consent ends approvals not yet redeemed
When a user removes their consent to an app on the account page, the system MUST remove the authorization codes issued to that app for the user and not yet redeemed, and MUST deny that app's device codes and CIBA requests the user approved and the app has not yet redeemed, so that none of them gives the app a token afterwards. Other apps' and other users' codes and approvals MUST stay.

#### Scenario: Unredeemed code after withdrawal
- **GIVEN** `web` asking for consent and `alice` who agreed to `openid offline_access` and received a code for `web`, not yet redeemed
- **WHEN** `alice` removes her consent to `web` and `web` then redeems the code
- **THEN** the response is 400 `invalid_grant` and no refresh token is issued

#### Scenario: Approved device code after withdrawal
- **GIVEN** the device flow, `cli` asking for consent, and a device code of `cli` that `alice` approved with `openid offline_access`
- **WHEN** `alice` removes her consent to `cli` and `cli` then polls with the device code
- **THEN** the response is 400 `access_denied` and no token is issued

#### Scenario: Approved CIBA request after withdrawal
- **GIVEN** CIBA, `bank` asking for consent, and a request of `bank` that `alice` approved with `openid offline_access`
- **WHEN** `alice` removes her consent to `bank` and `bank` then polls with the `auth_req_id`
- **THEN** the response is 400 `access_denied` and no token is issued

#### Scenario: Another app's code stays
- **GIVEN** `alice` with an unredeemed code for `web`, having agreed to `web` and to `bank`, both asking for consent
- **WHEN** `alice` removes her consent to `bank` and `web` redeems its code
- **THEN** the response is 200 with tokens

### Requirement: Clients can expose an API
A client SHALL accept a list of API scope names, `api_scopes`, from the configuration and the admin client form. Each name MUST be non-empty, without spaces or `/`, and not `.default`; otherwise loading fails naming `api_scopes` and the form answers 400. A client with no API scopes exposes no API.

#### Scenario: API configured
- **GIVEN** client `api-b` configured with `api_scopes` `["read","write"]`
- **WHEN** the server starts and an administrator opens the client's page
- **THEN** the page shows the scopes `read` and `write`

#### Scenario: Invalid scope name
- **WHEN** `api_scopes` holds `""`, `a b`, `a/b` or `.default`, in the configuration or the admin form
- **THEN** loading fails naming `api_scopes`, the form answers 400 naming the problem, and nothing is saved

### Requirement: A scope can name an API as the token's audience
A scope `api://<id>/<name>` or `<id>/<name>`, where `<id>` is a client exposing `<name>`, or `.default` for all its scopes, SHALL make the access token's `aud` that client and its `scope` the named API scope names, keeping `client_id` the requester. The ID token MUST stay for the requester. This SHALL apply to every grant that issues an access token; scopes naming no API client behave as before.

#### Scenario: Code flow for an API
- **GIVEN** client `web` and client `api-b` exposing `read` and `write`
- **WHEN** `web` completes the code flow with `scope=openid api://api-b/read`
- **THEN** the token response's `scope` is `openid api://api-b/read`, the access token has `aud` `api-b`, `client_id` `web` and `scope` `read`, and the ID token has `aud` `web`

#### Scenario: Default scope
- **GIVEN** client `api-b` exposing `read` and `write`
- **WHEN** a confidential client requests `client_credentials` with `scope=api-b/.default`
- **THEN** the access token has `aud` `api-b` and `scope` `read write`

#### Scenario: Refresh keeps the API
- **GIVEN** `web` holds a refresh token granted for `openid offline_access api://api-b/read`
- **WHEN** `web` refreshes it
- **THEN** the new access token has `aud` `api-b` and `scope` `read`

#### Scenario: Test API token for an API
- **GIVEN** the test API on and client `api-b` exposing `read`
- **WHEN** a test asks the test API for a token for `web` and `alice` with `scope` `openid api://api-b/read`
- **THEN** the access token has `aud` `api-b`, `sub` `alice`'s ID and `scope` `read`

#### Scenario: Scope naming a client without an API
- **GIVEN** client `other` exposing no API scopes
- **WHEN** `web` completes the code flow with `scope=openid api://other/read`
- **THEN** the access token has `aud` `web` and `scope` `openid api://other/read`, as before

### Requirement: Mistaken API scopes are refused
A request MUST be refused with `invalid_scope` when it names a scope an API does not expose, scopes of two APIs, or an API scope together with a scope other than `openid`, `profile`, `email`, `groups` and `offline_access`. The authorization endpoint SHALL return the error to the redirect URI with `state`; the token endpoint SHALL answer 400.

#### Scenario: Unknown scope of an API
- **GIVEN** client `api-b` exposing `read`
- **WHEN** `web` sends an authorization request with `scope=openid api://api-b/delete` and `state=s1`
- **THEN** the browser is redirected to the redirect URI with `error=invalid_scope` and `state=s1`, without a sign-in

#### Scenario: Two APIs
- **GIVEN** clients `api-a` and `api-b` each exposing `read`
- **WHEN** a confidential client requests `client_credentials` with `scope=api-a/.default api-b/.default`
- **THEN** the response is 400 `invalid_scope`

#### Scenario: API scope with another scope
- **GIVEN** client `api-b` exposing `read`
- **WHEN** the password grant is used with `scope=openid api://api-b/read custom`
- **THEN** the response is 400 `invalid_scope`

### Requirement: API tokens look like Entra's in Entra mode
With an Entra tenant ID, an access token for an API issued for a user SHALL also carry `scp` with the same scope names as `scope` and `azp` naming the requesting client. Without a tenant ID it MUST NOT carry `scp`.

#### Scenario: Entra API token
- **GIVEN** Entra tenant ID `T` and client `api-b` exposing `read`
- **WHEN** `web` completes the code flow at the tenant endpoints with `scope=openid api://api-b/read`
- **THEN** the access token has `aud` `api-b`, `scp` `read`, `azp` `web`, `tid` `T` and the user's `oid`

#### Scenario: No scp without a tenant
- **GIVEN** no tenant ID and client `api-b` exposing `read`
- **WHEN** `web` completes the code flow with `scope=openid api://api-b/read`
- **THEN** the access token has no `scp`

### Requirement: Token exchange is off unless a client is allowed
A client SHALL be allowed to exchange tokens only when `token_exchange` is set for it in the configuration or the admin client form, which MUST be refused for a public client. Another client using either exchange grant MUST get 400 `unauthorized_client`. Discovery SHALL list both grant types only while at least one client is allowed; a profile's discovery SHALL list only those its provider offers.

#### Scenario: Client not allowed (token exchange)
- **GIVEN** confidential client `api-a` without `token_exchange`, and no client with it
- **WHEN** `api-a` sends a valid exchange with either grant, and a client reads the discovery document
- **THEN** both exchanges are 400 `unauthorized_client`, and `grant_types_supported` lists neither grant type

#### Scenario: Client allowed
- **GIVEN** confidential client `api-a` with `token_exchange`
- **WHEN** a client reads the discovery document
- **THEN** `grant_types_supported` also lists `urn:ietf:params:oauth:grant-type:token-exchange` and `urn:ietf:params:oauth:grant-type:jwt-bearer`

#### Scenario: Public client refused
- **WHEN** a public client is given `token_exchange` in the configuration or the admin form
- **THEN** loading fails naming `token_exchange`, the form answers 400, and nothing is saved

### Requirement: RFC 8693 token exchange
An allowed client SHALL exchange with `grant_type` `urn:ietf:params:oauth:grant-type:token-exchange`, a `subject_token` of the access token type, and `scope`, `audience` and/or `resource` naming the target API. The answer SHALL carry `access_token`, `issued_token_type`, `token_type` `Bearer`, `expires_in` and `scope`. A missing or other subject token type, or an `actor_token` without its type, MUST give `invalid_request`; an `audience` or `resource` not matching the API, `invalid_target`.

#### Scenario: Exchange
- **GIVEN** `api-a` allowed to exchange, `api-b` exposing `read`, and an access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` exchanges it with `scope=api://api-b/read`
- **THEN** the response is 200 with `issued_token_type` `urn:ietf:params:oauth:token-type:access_token`, `token_type` `Bearer`, `scope` `api://api-b/read`, an access token with `aud` `api-b`, and no `refresh_token` or `id_token`

#### Scenario: Audience only
- **GIVEN** the same clients and token
- **WHEN** `api-a` exchanges it with `audience=api-b` and no `scope`
- **THEN** the access token has `aud` `api-b` and `scope` `read`

#### Scenario: Resource only
- **GIVEN** the same clients and token
- **WHEN** `api-a` exchanges it with `resource=api://api-b` and no `scope`
- **THEN** the access token has `aud` `api-b` and `scope` `read`

#### Scenario: Malformed exchange
- **WHEN** `api-a` sends the exchange without `subject_token`, with `subject_token_type` `urn:ietf:params:oauth:token-type:id_token`, or with an `actor_token` without `actor_token_type`
- **THEN** each response is 400 `invalid_request`

#### Scenario: Wrong target
- **WHEN** `api-a` sends `scope=api://api-b/read` with `audience=api-c`, or `audience` naming a client that exposes no API, or `scope=api://api-b/read` with `resource=api://api-c`
- **THEN** each response is 400 `invalid_target`

### Requirement: Entra on-behalf-of
An allowed client SHALL exchange with `grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`, `requested_token_use` `on_behalf_of`, the user's token as `assertion` and `scope` naming the target API, at the root and Entra tenant token endpoints. The answer SHALL carry `access_token`, `token_type` `Bearer`, `expires_in` and `scope`. Without `requested_token_use` `on_behalf_of` or `assertion` it MUST answer 400 `invalid_request`.

#### Scenario: On-behalf-of at the tenant endpoint
- **GIVEN** Entra tenant ID `T`, `api-a` allowed to exchange, `api-b` exposing `read`, and an access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` posts the on-behalf-of grant to `/T/oauth2/v2.0/token` with `scope=api://api-b/.default` and its client secret
- **THEN** the response is 200 with `token_type` `Bearer` and an access token with `aud` `api-b`, `scp` `read`, `azp` `api-a` and `alice`'s `oid`

#### Scenario: Missing on-behalf-of parameters
- **WHEN** `api-a` posts the jwt-bearer grant without `requested_token_use`, with `requested_token_use=other`, or without `assertion`
- **THEN** each response is 400 `invalid_request`

### Requirement: Only the requester's valid user tokens are exchanged
The subject token MUST be an access token signed by this identity provider with its OIDC issuer, unexpired, addressed to the requesting client (its `aud`, or one of the values of an `aud` array), issued for a user who exists and is enabled. Anything else, including an ID token, an app-only token or a token for another audience, MUST give 400 `invalid_grant` and issue nothing.

#### Scenario: Token for another audience
- **GIVEN** an access token for `alice` with `aud` `web`
- **WHEN** `api-a` exchanges it
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Subject token with an aud array
- **GIVEN** the Auth0 profile, `api-a` allowed to exchange, and an access token for `alice` whose `aud` is the array of `api-a` and the userinfo URL
- **WHEN** `api-a` exchanges it for `api://api-b/read`, and `web` exchanges the same token
- **THEN** the first response is 200 with an access token with `aud` `api-b`, and the second is 400 `invalid_grant`

#### Scenario: Invalid subject tokens
- **WHEN** `api-a` exchanges a token with a broken signature, an expired token, an ID token issued to `api-a`, a `client_credentials` token of `api-a`, or a garbage string
- **THEN** each response is 400 `invalid_grant`

#### Scenario: User disabled
- **GIVEN** an access token for `alice` with `aud` `api-a`, after which `alice` is disabled
- **WHEN** `api-a` exchanges it
- **THEN** the response is 400 `invalid_grant`

### Requirement: The exchanged token keeps the user and the sign-in
The issued access token SHALL have the subject token's `sub`, `auth_time`, `amr` and `sid`, with Entra's user claims when a tenant ID is set, `aud` the target API, `client_id` the requesting client, a new `jti`, and the usual access-token lifetime. The requesting client's fault MUST apply to it, and a scope the target does not expose MUST give `invalid_scope`.

#### Scenario: Claims kept
- **GIVEN** an access token for `alice` with `aud` `api-a` from a browser sign-in with password and TOTP, so it has `amr`, `auth_time` and `sid`
- **WHEN** `api-a` exchanges it for `api://api-b/read`
- **THEN** the new token has the same `sub`, `auth_time`, `amr` and `sid`, `client_id` `api-a`, a different `jti`, and `expires_in` close to the access-token lifetime

#### Scenario: Requester's fault applies
- **GIVEN** `api-a` with fault `bad_signature`, and a valid access token for `alice` with `aud` `api-a` obtained before the fault was set
- **WHEN** `api-a` exchanges it
- **THEN** the response is 200 and the new access token does not verify with the JWKS key

#### Scenario: Scope not exposed
- **GIVEN** `api-b` exposing `read`
- **WHEN** `api-a` exchanges a valid token with `scope=api://api-b/delete`, or with a scope naming no API
- **THEN** each response is 400 `invalid_scope`

### Requirement: Consent is needed for the target scopes
When the requesting client asks for consent and the user has not agreed to the requested scopes for it, the exchange MUST answer 400 `invalid_grant` with `suberror` `consent_required`. Once the user has agreed to them, the exchange SHALL succeed. `offline_access` in the requested scope MUST be agreed to as well, as for the other grants.

#### Scenario: Consent missing, then given
- **GIVEN** `api-a` allowed to exchange and set to ask for consent, and a valid access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` exchanges it for `api://api-b/read`, then `alice` signs in to `api-a` in the browser with that scope and chooses Allow, and `api-a` exchanges the token again
- **THEN** the first response is 400 `invalid_grant` with `suberror` `consent_required`, and the second is 200

#### Scenario: Consent without offline_access
- **GIVEN** `api-a` allowed to exchange and set to ask for consent, and `alice` has agreed to `api://api-b/read` for `api-a` but not to `offline_access`
- **WHEN** `api-a` posts the on-behalf-of grant with a valid token for `alice` and `scope=api://api-b/read offline_access`
- **THEN** the response is 400 `invalid_grant` with `suberror` `consent_required` and no tokens

### Requirement: Refresh tokens from token exchange
An on-behalf-of exchange whose scope includes `offline_access` SHALL also return a `refresh_token` for the requesting client, as Entra does, at the root and Entra tenant token endpoints; without `offline_access` it MUST NOT. It MUST NOT return an `id_token` either way. RFC 8693 token exchange MUST NOT return a `refresh_token`, with or without `offline_access`, as common RFC 8693 servers do by default.

#### Scenario: On-behalf-of with offline_access
- **GIVEN** Entra tenant ID `T`, `api-a` allowed to exchange, `api-b` exposing `read`, and an access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` posts the on-behalf-of grant to `/T/oauth2/v2.0/token` with `scope=api://api-b/.default openid profile offline_access`
- **THEN** the response is 200 with `token_type` `Bearer`, an access token with `aud` `api-b`, a `refresh_token`, and no `id_token`

#### Scenario: On-behalf-of with offline_access without a profile
- **GIVEN** no emulation profile, `api-a` allowed to exchange, `api-b` exposing `read`, and an access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` posts the on-behalf-of grant to `/token` with `scope=api://api-b/read offline_access`
- **THEN** the response is 200 with an access token with `aud` `api-b` and a `refresh_token` that `/token` accepts for `api-a`

#### Scenario: On-behalf-of without offline_access
- **GIVEN** the same clients and token
- **WHEN** `api-a` posts the on-behalf-of grant with `scope=api://api-b/.default`
- **THEN** the response is 200 with an access token and no `refresh_token`

#### Scenario: RFC 8693 with offline_access
- **GIVEN** the same clients and token
- **WHEN** `api-a` exchanges it with `grant_type` `urn:ietf:params:oauth:grant-type:token-exchange` and `scope=api://api-b/read offline_access`
- **THEN** the response is 200 with an access token with `aud` `api-b` and no `refresh_token` or `id_token`

### Requirement: Refreshing an on-behalf-of grant
The requester SHALL redeem that refresh token at the root and Entra tenant token endpoints for an access token with the exchange's `sub`, `auth_time`, `amr` and `sid`, `aud` the target API, `client_id` (and `azp` with a tenant) the requester, its fault applied, a new refresh token while `offline_access` stays, and no ID token. The user's sign-out MUST NOT end it; the requester losing `token_exchange` MUST.

#### Scenario: Refresh at the tenant endpoint
- **GIVEN** Entra tenant ID `T` and a refresh token from "On-behalf-of with offline_access", for a token from a password and TOTP sign-in
- **WHEN** `api-a` posts `grant_type=refresh_token` with it and its secret to `/T/oauth2/v2.0/token`
- **THEN** the response is 200 with a new `refresh_token`, no `id_token`, and an access token with `aud` `api-b`, `scp` `read`, `azp` `api-a`, `alice`'s `oid`, and the subject token's `sub`, `auth_time`, `amr` and `sid`

#### Scenario: Still valid after the user signs out
- **GIVEN** a refresh token from "On-behalf-of with offline_access", after which `alice` signs out at `/T/oauth2/v2.0/logout` and her session ends
- **WHEN** `api-a` redeems it at `/T/oauth2/v2.0/token`
- **THEN** the response is 200 with an access token with `aud` `api-b`

#### Scenario: Requester no longer allowed
- **GIVEN** a refresh token from "On-behalf-of with offline_access", after which an administrator turns `token_exchange` off for `api-a`
- **WHEN** `api-a` redeems it at `/token`
- **THEN** the response is 400 `invalid_grant` and no token is issued

#### Scenario: Another client or a disabled user
- **GIVEN** a refresh token from "On-behalf-of with offline_access"
- **WHEN** confidential client `web` redeems it with its own secret, and, after `alice` is disabled, `api-a` redeems it
- **THEN** both responses are 400 `invalid_grant`

#### Scenario: Requester's fault applies on refresh
- **GIVEN** a refresh token from "On-behalf-of with offline_access", after which `api-a` gets fault `bad_signature`
- **WHEN** `api-a` redeems it at `/token`
- **THEN** the response is 200 and the new access token does not verify with the JWKS key

### Requirement: Clients can ask for an empty groups claim
For a client with `empty_groups` set, a user without groups SHALL get `groups` as an empty array in the ID token and in userinfo wherever scope `groups` or `profile` would carry the claim. Without the setting the claim SHALL be left out for such a user, as before.

#### Scenario: Empty groups for a client that asks
- **GIVEN** client `web` with `empty_groups` set and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid profile` and calls userinfo with the access token
- **THEN** the ID token and the userinfo answer both have `groups` `[]`

#### Scenario: No groups claim by default
- **GIVEN** client `web` without `empty_groups` and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid profile`
- **THEN** the ID token has no `groups`

#### Scenario: Empty groups needs the scope
- **GIVEN** client `web` with `empty_groups` set and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid email`
- **THEN** the ID token has no `groups`

#### Scenario: Empty groups setting is validated
- **GIVEN** a configuration file whose client has `empty_groups` set to the string `"yes"`
- **WHEN** the server starts
- **THEN** it refuses to start with an error naming the client's `empty_groups`

#### Scenario: Empty groups on the admin form
- **GIVEN** an administrator editing client `web`
- **WHEN** they tick "Send an empty groups claim" and save, then open the client again
- **THEN** the setting is stored and the box is shown ticked; saving without it clears it

### Requirement: Clients can mark scopes as required
A client's `required_scopes` SHALL be shown on the consent page, the device confirmation page and the CIBA review page like `openid`: without a checkbox, and granted with Allow whatever the form posts. Only requested scopes are granted; a required scope the request did not name MUST NOT be added. Each value MUST be a scope token (no whitespace or quotation marks), refused at load naming the client and on the admin form with the form shown again.

#### Scenario: Required scope shown fixed
- **GIVEN** client `web` with consent and `required_scopes` `["email"]`
- **WHEN** alice's browser asks for `openid profile email`
- **THEN** the consent page has a checkbox for `profile` and none for `email`

#### Scenario: Required scope granted without its box
- **GIVEN** that consent page
- **WHEN** the browser allows with no scope checked
- **THEN** the tokens' scope is `openid email`

#### Scenario: Required scope not requested
- **GIVEN** client `web` with consent and `required_scopes` `["email"]`
- **WHEN** alice's browser asks for `openid profile` and allows it
- **THEN** the tokens' scope is `openid profile`

#### Scenario: Required scopes from the admin form
- **GIVEN** an administrator signed in
- **WHEN** they save client `web` with "Required scopes" `email`, and then with `"email`
- **THEN** the first save is stored; the second answers 400 with the form and an error, and the stored list is unchanged

#### Scenario: Invalid required scope
- **WHEN** the server loads a config file whose client `spa` has `required_scopes` `["a b"]`
- **THEN** loading fails with a message naming client `spa` and the value

### Requirement: Authorization responses as signed JWTs (JARM)
With `response_mode` `query.jwt`, `fragment.jwt` or `form_post.jwt` the system SHALL deliver the authorization response as one parameter `response` in the query, the fragment, or a posting page: a JWT signed with the client's authorization response algorithm, with claims `iss`, `aud` (the client ID), `exp` (ten minutes on) and the response parameters. `jwt` SHALL mean `query.jwt` for `response_type=code` and `fragment.jwt` otherwise.

#### Scenario: Code in a signed response
- **GIVEN** a signed-in browser and client `web`
- **WHEN** it sends a request with `response_type=code`, `state=s1` and `response_mode=query.jwt`
- **THEN** the browser is redirected to the redirect URI with only `response` in the query, a JWT whose header has `alg` `RS256` and the `kid` of the published RS256 key, which verifies with that key, and whose claims are `iss`, `aud` `web`, an `exp` ten minutes after now, `code` and `state` `s1`; and that code can be redeemed

#### Scenario: Default JARM mode per response type
- **GIVEN** a signed-in browser and client `spa` allowed the implicit and hybrid response types
- **WHEN** it sends one request with `response_type=code` and one with `response_type=code id_token token`, both with `response_mode=jwt`
- **THEN** the first answer carries `response` in the query, and the second in the fragment, with `code`, `access_token`, `token_type`, `expires_in` and `id_token` among its claims

#### Scenario: Posted signed response
- **WHEN** a signed-in browser sends a request with `response_type=code` and `response_mode=form_post.jwt`
- **THEN** the answer is 200 with a page that posts exactly one field, `response`, to the redirect URI, holding a signed JWT with the `code`

#### Scenario: Tampered signed response
- **GIVEN** a signed response JWT from `query.jwt`
- **WHEN** a verifier changes one bit of its signature, or changes `code` in its payload
- **THEN** it no longer verifies with the published key

### Requirement: JARM errors are signed too
When a request asking for a JARM mode fails after its client and redirect URI are known, the system SHALL deliver the error (`error`, `error_description`, `state`) in a signed `response` in the requested JARM mode. `query.jwt` MUST be refused with `invalid_request` for a response type that returns tokens, as the JWT is not encrypted; that error is delivered with `fragment.jwt`.

#### Scenario: Error in a signed response
- **GIVEN** client `web`
- **WHEN** a signed-in browser sends `response_type=bogus`, `response_mode=query.jwt` and `state=s1`, and a browser without a session sends `response_type=code` with `prompt=none`
- **THEN** each redirect carries only `response`, whose claims hold `error` (`unsupported_response_type`, `login_required`), `state` `s1`, `iss` and `aud` `web`, and no `code`

#### Scenario: Tokens refused in the query
- **GIVEN** client `spa` allowed the implicit response types
- **WHEN** a signed-in browser sends `response_type=id_token token` with `response_mode=query.jwt`
- **THEN** the redirect has no query, and its fragment carries only `response`, whose claims hold `error` `invalid_request` and no token

#### Scenario: Unknown or bad client stays a page
- **WHEN** a browser sends `response_mode=query.jwt` with an unknown `client_id`, or with a `redirect_uri` that is not registered
- **THEN** the answer is the 400 error page and nothing is sent to the redirect URI

### Requirement: The JARM algorithm is chosen per client
A client SHALL accept `authorization_signed_response_alg` from the configuration, the admin client form, the test API's client call and dynamic registration, which SHALL return it. It defaults to RS256 and MUST be an algorithm a client's access tokens may use (an enabled asymmetric algorithm, RS256 only under the Google and Firebase profiles); anything else MUST be refused naming the enabled algorithms.

#### Scenario: Algorithm chosen
- **GIVEN** ES256 enabled and client `web` with `authorization_signed_response_alg` `ES256`
- **WHEN** a signed-in browser sends a request with `response_mode=query.jwt`
- **THEN** the `response` JWT has `alg` `ES256` and the `kid` of the ES256 key, and verifies with it

#### Scenario: Algorithm refused
- **GIVEN** only RS256 enabled, and registration on
- **WHEN** a configured client has `authorization_signed_response_alg` `ES256`, `HS256` or `none`, an administrator saves a client with `ES256`, and an app registers with `ES256`
- **THEN** loading fails naming the client and the setting, the form answers 400 and saves nothing, and registration answers 400 `invalid_client_metadata`

#### Scenario: Registration returns the algorithm
- **GIVEN** registration on and PS256 enabled
- **WHEN** an app registers with `authorization_signed_response_alg` `PS256`, and another without it
- **THEN** the answers are 201 carrying `PS256` and `RS256`

### Requirement: Providers without JARM refuse it at their paths
At the authorization paths and discovery documents of an emulated provider (Entra, Cognito, Okta, Auth0, Google, Firebase), none of which offers JARM, the system SHALL refuse the JARM modes as unsupported response modes and leave them and `authorization_signing_alg_values_supported` out of discovery. IdPify's own root paths SHALL keep them under every profile.

#### Scenario: Entra tenant path
- **GIVEN** the Entra profile with tenant `T` and a signed-in browser
- **WHEN** it sends `/T/oauth2/v2.0/authorize` with `response_type=code` and `response_mode=query.jwt`, and reads the tenant discovery
- **THEN** the redirect carries `error=invalid_request` in the query and no `response`, and discovery lists no JARM mode and no `authorization_signing_alg_values_supported`

#### Scenario: Root path under a profile
- **GIVEN** the Entra profile and a signed-in browser
- **WHEN** it sends `/authorize` with `response_mode=query.jwt`
- **THEN** the redirect carries a signed `response` with the code

### Requirement: Userinfo can be a signed JWT
A client with `userinfo_signed_response_alg` SHALL receive its userinfo answer as a JWT signed with that algorithm (`Content-Type: application/jwt`), holding the userinfo claims plus `iss` and `aud` (the client ID). The setting MUST be an algorithm the client's access tokens may use and is set in the configuration, the admin client form, the test API's client call and registration, which returns it. Without it the answer stays JSON.

#### Scenario: Signed userinfo
- **GIVEN** ES256 enabled and client `web` with `userinfo_signed_response_alg` `ES256`
- **WHEN** userinfo receives an access token of `web`
- **THEN** the answer is 200 with `Content-Type` `application/jwt`, a JWT with `alg` `ES256` and the `kid` of the published ES256 key that verifies with it, whose claims are `sub`, the scope's claims, `iss` and `aud` `web`

#### Scenario: JSON without the setting
- **GIVEN** client `web` without `userinfo_signed_response_alg`
- **WHEN** userinfo receives its access token
- **THEN** the answer is JSON as before

#### Scenario: Userinfo algorithm refused
- **GIVEN** only RS256 enabled, and registration on
- **WHEN** a configured client has `userinfo_signed_response_alg` `ES256` or `none`, an administrator saves a client with `ES256`, and an app registers with `ES256`
- **THEN** loading fails naming the client and the setting, the form answers 400 and saves nothing, and registration answers 400 `invalid_client_metadata`

### Requirement: ID tokens can be encrypted
A client with `id_token_encrypted_response_alg` (`RSA-OAEP` or `RSA-OAEP-256`) SHALL receive every ID token, from the token endpoint and the authorization endpoint, signed as usual and then encrypted as a compact JWE to its RSA key with `use` `enc` (from `jwks` or `jwks_uri`), with `cty` `JWT` and that key's `kid` in the header. `id_token_encrypted_response_enc` SHALL be `A128CBC-HS256` (the default), `A256CBC-HS512`, `A128GCM` or `A256GCM`. Logout tokens stay signed only.

#### Scenario: Encrypted ID token
- **GIVEN** client `web` with an RSA key `e1` with `use` `enc` and `id_token_encrypted_response_alg` `RSA-OAEP-256`
- **WHEN** it redeems a code
- **THEN** the `id_token` has five parts, its header has `alg` `RSA-OAEP-256`, `enc` `A128CBC-HS256`, `cty` `JWT` and `kid` `e1`, and decrypting it with `e1`'s private key gives a signed ID token that verifies with the published key and carries the right `aud`, `nonce` and `at_hash`

#### Scenario: Every content encryption
- **GIVEN** client `web` with an encryption key
- **WHEN** it receives ID tokens with each `id_token_encrypted_response_enc` value and with `RSA-OAEP`
- **THEN** each decrypts to the signed ID token, and changing one byte of the ciphertext or the tag makes decryption fail

#### Scenario: Encrypted ID token from the authorization endpoint
- **GIVEN** client `spa` allowed the implicit response types, with an encryption key and `id_token_encrypted_response_alg` `RSA-OAEP`
- **WHEN** a signed-in browser sends `response_type=id_token` with a `nonce`
- **THEN** the fragment's `id_token` is a JWE that decrypts to a signed ID token with that `nonce`

#### Scenario: Encryption key from a URL
- **GIVEN** ID token encryption set for client `web`, whose `jwks_uri` serves an RSA key with `use` `enc`, for client `down`, whose `jwks_uri` answers 500, and for client `nokey`, whose `jwks_uri` serves only a signature key
- **WHEN** each redeems a code
- **THEN** `web`'s ID token decrypts with that key, `down` gets 500 `server_error` saying the client's keys could not be fetched, `nokey` gets 500 `server_error` naming the missing key with `use` `enc`, and neither of those two gets a token

#### Scenario: Encryption settings refused
- **WHEN** a configured client sets `id_token_encrypted_response_enc` without `_alg`, `_alg` `RSA1_5` or `ECDH-ES`, `_enc` `A192GCM`, or `_alg` with inline `jwks` holding no RSA key with `use` `enc`, and an app registers with each of these
- **THEN** each load fails naming the client and the setting, and each registration answers 400 `invalid_client_metadata`

### Requirement: Discovery lists signed userinfo and ID token encryption
Discovery at IdPify's own paths SHALL list `userinfo_signing_alg_values_supported` (the client algorithms), `id_token_encryption_alg_values_supported` (`["RSA-OAEP","RSA-OAEP-256"]`) and `id_token_encryption_enc_values_supported` (`["A128CBC-HS256","A256CBC-HS512","A128GCM","A256GCM"]`).

#### Scenario: Listed in discovery
- **WHEN** a client reads the root discovery document
- **THEN** it holds the three members with those values

### Requirement: Providers without them keep plain answers
No emulated provider offers signed userinfo or encrypted ID tokens, so at an emulated provider's token, authorization and userinfo paths the system SHALL issue plain signed ID tokens and JSON userinfo whatever the client's settings, and the provider's discovery documents SHALL leave the three members out.

#### Scenario: Entra tenant paths
- **GIVEN** the Entra profile and client `web` with ID token encryption set, and the Okta profile with client `web` set to signed userinfo
- **WHEN** under Entra `web` redeems a code at the tenant token path and reads the tenant discovery, and under Okta it sends its access token to `/oauth2/default/v1/userinfo` and to `/userinfo`
- **THEN** the tenant ID token has three parts, the tenant discovery has none of the three members, Okta's userinfo answers JSON, and `/userinfo` answers a signed JWT

### Requirement: Actor tokens in token exchange
An RFC 8693 exchange MAY carry an `actor_token` of `actor_token_type` `urn:ietf:params:oauth:token-type:access_token`: a valid access token of this identity provider addressed to the requester, for a user or an app. The issued token SHALL then carry `act` with the actor token's `sub`, and the subject token's `act`, if any, nested in it as `act`. Without an actor token the subject token's `act` SHALL be kept. Introspection SHALL return `act`.

#### Scenario: Delegation
- **GIVEN** `api-a` allowed to exchange, `api-b` exposing `read`, an access token for `alice` with `aud` `api-a`, and a `client_credentials` token of `api-a`
- **WHEN** `api-a` exchanges the user's token for `api://api-b/read` with the `client_credentials` token as `actor_token`
- **THEN** the new access token has `alice`'s `sub` and `act` `{"sub": "api-a"}`, and introspecting it returns the same `act`

#### Scenario: Delegation chain
- **GIVEN** the token from "Delegation", `api-b` allowed to exchange, `api-c` exposing `write`, and a `client_credentials` token of `api-b`
- **WHEN** `api-b` exchanges that token for `api://api-c/write` with its `client_credentials` token as `actor_token`, and then exchanges it again without an actor token
- **THEN** the first new token has `act` `{"sub": "api-b", "act": {"sub": "api-a"}}`, and the second has `act` `{"sub": "api-a"}`

### Requirement: Invalid actor tokens are refused
An `actor_token_type` other than the access token type, or without `actor_token`, MUST give 400 `invalid_request`. An actor token that is not a valid unexpired access token of this identity provider, is not addressed to the requester, or names a user who no longer exists or is disabled MUST give 400 `invalid_grant`. Nothing is issued.

#### Scenario: Invalid actor tokens
- **GIVEN** `api-a` allowed to exchange and a valid access token for `alice` with `aud` `api-a`
- **WHEN** `api-a` exchanges it with `actor_token_type` `urn:ietf:params:oauth:token-type:id_token`, with `actor_token_type` and no `actor_token`, and with actor tokens that have a broken signature, have expired, or are `client_credentials` tokens of `web`
- **THEN** the first two answers are 400 `invalid_request` and the others 400 `invalid_grant`

### Requirement: Resource indicators name the API
At `/authorize`, `/par` and the token endpoint's `client_credentials`, `password` and token-exchange grants, a `resource` parameter (RFC 8707) SHALL name the target API, as `api://<client_id>` or as the API client's ID when that is an absolute URI. Scope values the API exposes then stand for that API's scopes; with none, the tokens get all of them. The access token's `aud` is that API.

#### Scenario: Authorization request with a resource
- **GIVEN** `api-b` exposing `read` and `write`, and `web`
- **WHEN** `web` signs `alice` in with `scope=openid read` and `resource=api://api-b` and redeems the code
- **THEN** the access token has `aud` `api-b` and `scope` `read`

#### Scenario: Client credentials with a resource
- **GIVEN** an API client with ID `https://api.example/` exposing `read` and `write`
- **WHEN** `web` uses the client credentials grant with `resource=https://api.example/` and no scope
- **THEN** the access token has `aud` `https://api.example/` and `scope` `read write`

### Requirement: Resources at the code and refresh grants
At the `authorization_code` and `refresh_token` grants a `resource` SHALL be accepted when it names the API the tokens are for, and MUST give 400 `invalid_target` otherwise. As with a wrong PKCE verifier, the refused request uses the code or refresh token up.

#### Scenario: Resource when redeeming
- **GIVEN** a code from "Authorization request with a resource" and a refresh token issued with it
- **WHEN** `web` redeems the code with `resource=api://api-b`, refreshes with `resource=api://api-b`, and refreshes the new refresh token with `resource=api://api-c`
- **THEN** the first two answers are 200, and the third is 400 `invalid_target`

### Requirement: Mistaken resource indicators are refused
A `resource` that is not an absolute URI, has a fragment, names no client with API scopes, is given more than once, or names another API than the request's API scopes MUST give `invalid_target`: at `/authorize` sent to the redirect URI like other errors, elsewhere a 400 answer. At an emulated provider's own paths `resource` keeps that provider's handling: it is not read there, and token exchange refuses it.

#### Scenario: Mistaken resources
- **GIVEN** `api-b` and `api-c` exposing `read`
- **WHEN** `web` uses the client credentials grant with `resource` `api-b`, `api://api-b#x`, `api://web`, `api://api-b` twice, and `api://api-c` with `scope=api://api-b/read`
- **THEN** each response is 400 `invalid_target`

#### Scenario: Mistaken resource at authorization
- **WHEN** `web` sends an authorization request with `resource=api://nothing`
- **THEN** the browser is redirected to `web`'s redirect URI with `error=invalid_target`

#### Scenario: Resource at a provider's paths
- **GIVEN** the Okta profile and `api-a` allowed to exchange
- **WHEN** `api-a` exchanges a valid token at Okta's token path with `resource=api://api-b`, and uses the client credentials grant there with `scope=api://api-b/read` and `resource=api://nothing`
- **THEN** the first answer is 400 `invalid_target` and the second 200

### Requirement: Loopback redirect URIs accept any port
As RFC 8252 section 7.3 requires, at IdPify's own paths a registered `http` redirect URI whose host is `127.0.0.1` or `[::1]` SHALL match a requested one that differs only in its port, any port or none. Scheme, host, path and query MUST match exactly, and a URI with user information or a fragment MUST NOT match. The answer SHALL go to the URI as requested. `localhost` SHALL keep exact matching.

#### Scenario: Loopback redirect URI with another port
- **GIVEN** a client `cli` registered with the redirect URIs `http://127.0.0.1/callback` and `http://[::1]:8080/callback`
- **WHEN** `alice` signs in through `/authorize` with `redirect_uri=http://127.0.0.1:53817/callback`, and again with `redirect_uri=http://[::1]:61000/callback`
- **THEN** each time the browser is redirected to the requested URI, port included, with a `code`, and the code is redeemed at the token endpoint with that same `redirect_uri`

#### Scenario: Loopback redirect URI differing in more than the port
- **GIVEN** the client `cli` registered with `http://127.0.0.1/callback`
- **WHEN** a browser requests `/authorize` with a `redirect_uri` of `http://127.0.0.1:53817/other`, `http://127.0.0.1:53817/callback?x=1`, `https://127.0.0.1:53817/callback`, `http://127.0.0.2:53817/callback`, `http://localhost:53817/callback`, `http://evil@127.0.0.1:53817/callback` or `http://127.0.0.1:53817/callback#f`
- **THEN** each response is 400 with an "Invalid redirect_uri" page and no `Location` header

#### Scenario: Localhost redirect URI needs its port
- **GIVEN** a client registered with `http://localhost:8080/callback`
- **WHEN** a browser requests `/authorize` with `redirect_uri=http://localhost:9090/callback`
- **THEN** the response is 400 with an "Invalid redirect_uri" page

#### Scenario: Token request with another loopback port
- **GIVEN** a code issued to `cli` for `redirect_uri=http://127.0.0.1:53817/callback`
- **WHEN** the code is redeemed with `redirect_uri=http://127.0.0.1:53818/callback`
- **THEN** the response is 400 `invalid_grant`

### Requirement: Claims requested for the ID token and userinfo

The authorization endpoint, pushed authorization requests and request objects SHALL accept the `claims` parameter. Each requested claim the IdP holds for the user (`name`, `preferred_username`, `email`, `email_verified`, `groups`) SHALL be added to the ID token or the userinfo answer as requested, also without its scope, subject to the client's reach setting. Unknown claims SHALL be ignored. A `claims` value that is not a JSON object of that shape SHALL be refused with `invalid_request`.

#### Scenario: Claim in the ID token without its scope

- **GIVEN** the client web without consent
- **WHEN** alice authorizes web with scope `openid` and `claims` `{"id_token":{"email":null}}` and the code is redeemed
- **THEN** the ID token has `email` `alice@x.test`, and userinfo with the access token has no `email`

#### Scenario: Claims at userinfo without their scope

- **GIVEN** the client web without consent
- **WHEN** alice authorizes web with scope `openid` and `claims` `{"userinfo":{"name":null,"email":null}}` and the code is redeemed
- **THEN** userinfo has `name` and `email`, and the ID token has neither

#### Scenario: Claims in a request object and a pushed request

- **GIVEN** a client with keys for request objects
- **WHEN** alice authorizes it once with a request object whose `claims` member is `{"id_token":{"email":null}}` and once with a pushed request carrying the same `claims`
- **THEN** both ID tokens have `email`

#### Scenario: Unknown claims ignored

- **GIVEN** the client web
- **WHEN** alice authorizes web with `claims` `{"id_token":{"shoe_size":{"essential":true}}}`
- **THEN** the code is issued and the ID token has no `shoe_size`

#### Scenario: Malformed claims refused

- **GIVEN** the client web
- **WHEN** authorization requests carry `claims` `not json`, `{"id_token":[]}` and `{"id_token":{"email":{"essential":"yes"}}}`
- **THEN** each is redirected to web with `error=invalid_request`

#### Scenario: Refreshed ID token keeps requested claims

- **GIVEN** a code issued for scope `openid offline_access` with `claims` `{"id_token":{"email":null}}`
- **WHEN** the refresh token is used
- **THEN** the new ID token has `email`

### Requirement: Essential acr and requested subject

An essential `acr` request SHALL be met as `acr_values` is: values including only `mfa` require a second factor, and values that include neither `mfa` nor `1fa` SHALL be refused with `access_denied` before sign-in. A voluntary `acr` request SHALL not change the sign-in. A requested `sub` `value` that is not the signed-in user's subject SHALL be answered with `access_denied`.

#### Scenario: Essential acr requires a second factor

- **GIVEN** alice with a TOTP factor and web's MFA policy `none`
- **WHEN** she authorizes web with `claims` `{"id_token":{"acr":{"essential":true,"values":["mfa"]}}}` and enters her password
- **THEN** she is asked for her second factor, and after it the ID token has `acr` `mfa`

#### Scenario: Voluntary acr leaves the sign-in alone

- **GIVEN** alice with a TOTP factor and web's MFA policy `none`
- **WHEN** she authorizes web with `claims` `{"id_token":{"acr":{"values":["mfa"]}}}` and enters her password
- **THEN** the code is issued without a second factor

#### Scenario: Essential acr that cannot be met

- **GIVEN** the client web
- **WHEN** an authorization request asks for `{"id_token":{"acr":{"essential":true,"values":["urn:gold"]}}}`
- **THEN** it is redirected to web with `error=access_denied` before any sign-in

#### Scenario: Requested subject is another user

- **GIVEN** alice signed in
- **WHEN** she authorizes web with `claims` `{"id_token":{"sub":{"value":"<bob's subject>"}}}`
- **THEN** the answer is `error=access_denied` and no code

### Requirement: A client's reach of the claims parameter

A client's `claims_parameter` SHALL be `claims` (the default) or `scopes`. With `claims`, requested claims beyond the granted scopes SHALL be added, and for a client that asks for consent each SHALL be listed on the consent page with its own choice and remembered with the consent. With `scopes`, requested claims SHALL be added only when a granted scope covers them. Another value SHALL be refused by the config file, the admin form and the test API.

#### Scenario: Extra claim on the consent page

- **GIVEN** a client that asks for consent, and alice who has not agreed to anything
- **WHEN** she authorizes it with scope `openid` and `claims` `{"id_token":{"email":null}}`, the consent page lists the email claim, and she allows it
- **THEN** the ID token has `email`, and a second request with the same `claims` gets no consent page

#### Scenario: Extra claim declined

- **GIVEN** a client that asks for consent
- **WHEN** alice authorizes it with scope `openid` and `claims` `{"id_token":{"email":null}}` and unchecks the email claim
- **THEN** the code is issued and the ID token has no `email`

#### Scenario: Claims kept within the scopes

- **GIVEN** web with `claims_parameter` `scopes`
- **WHEN** alice authorizes web with scope `openid` and `claims` `{"id_token":{"email":null}}`
- **THEN** the ID token has no `email`, and with scope `openid email` and `claims` `{"userinfo":{"email":null}}` userinfo has `email`

#### Scenario: Unknown reach refused

- **GIVEN** the config file, the admin form and the test API
- **WHEN** a client's `claims_parameter` is set to `all`
- **THEN** the config stops startup naming `claims_parameter`, and the form and the test API answer 400 naming it

### Requirement: Claims parameter in discovery

The discovery document at the IdP's own paths SHALL say `claims_parameter_supported: true`. An emulated provider's paths SHALL ignore the `claims` parameter and their discovery SHALL say `false`.

#### Scenario: Discovery advertises the claims parameter

- **GIVEN** the IdP without a profile
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** `claims_parameter_supported` is `true`

#### Scenario: Provider paths ignore the claims parameter

- **GIVEN** the Entra profile
- **WHEN** a client reads the tenant's discovery document and alice authorizes web at the tenant's authorization path with `claims` `{"id_token":{"email":null}}` and scope `openid`
- **THEN** discovery's `claims_parameter_supported` is `false` and the ID token has no `email`

### Requirement: A claims value is one JSON object

A `claims` value that has anything but white space after its JSON object SHALL be refused with `invalid_request`, at the authorization endpoint, in pushed requests and in request objects, before the user is asked anything. A claim the user unchecked on the consent page MUST NOT be issued, whatever the form of the value.

#### Scenario: Claims with text after the object refused

- **GIVEN** a client that asks for consent
- **WHEN** alice's authorization requests carry `claims` `{"id_token":{"email":null}}}`, `{"id_token":{"email":null}}]` and `{"id_token":{"email":null}} {}`
- **THEN** each is redirected with `error=invalid_request` and no consent page is shown

#### Scenario: Claims with trailing white space accepted

- **GIVEN** a client that asks for consent
- **WHEN** alice's authorization request carries `claims` `{"id_token":{"email":null}} ` (a trailing space)
- **THEN** the consent page is shown and lists the email claim

### Requirement: Revoking a user's sessions ends the exchange of their older access tokens
When all of a user's sessions are revoked (the admin page, the account page's Sign out everywhere, the test API), the system SHALL record the time and MUST refuse with 400 `invalid_grant` a token exchange (RFC 8693 or on-behalf-of) whose subject or actor token is an access token of that user issued at or before it. Access tokens issued after it SHALL be exchanged as before.

#### Scenario: Exchange of an access token from before the revocation
- **GIVEN** an access token of `alice` addressed to `api-a`, issued two seconds before the test API revokes her sessions
- **WHEN** `api-a` exchanges it with RFC 8693 and with on-behalf-of (with `offline_access`)
- **THEN** both answers are 400 `invalid_grant`, and an access token of `alice` issued two seconds after the revocation is exchanged with 200

#### Scenario: Actor token from before the revocation
- **GIVEN** an access token of `alice` issued before her sessions were revoked and one issued after
- **WHEN** `api-a` exchanges the new token with the old one as `actor_token`
- **THEN** the answer is 400 `invalid_grant`

### Requirement: Revoking a user's sessions ends their approved requests
When all of a user's sessions are revoked, the system MUST delete the user's unredeemed authorization codes and deny the device codes and CIBA requests the user approved that have not been redeemed.

#### Scenario: Codes approved before the revocation
- **GIVEN** an unredeemed authorization code of `web`, an approved device code of `cli` and an approved CIBA request of `bank`, all for `alice`
- **WHEN** her sessions are revoked and each is redeemed
- **THEN** the code gets 400 `invalid_grant`, and the device code and the CIBA request get 400 `access_denied`

### Requirement: An authorization response is ordered with revocations
An authorization response SHALL be made under the same ordering as token requests: a revocation of all of the user's sessions, a withdrawal of consent, or a disable that happens while the response is being made MUST either come after it, and then end what it made, or come before it, and then the response MUST be the `access_denied` error with no code or token.

#### Scenario: Authorization response racing the revocation
- **GIVEN** `alice` signed in, and all of her sessions revoked after her authorization request to `web` was checked but before its code is made
- **WHEN** the response is sent
- **THEN** it carries `error` `access_denied` and no `code`, and no code is stored

#### Scenario: Authorization response racing a consent withdrawal
- **GIVEN** a client that asks for consent, to which `alice` agreed, and her consent withdrawn after her next authorization request was checked but before its code is made
- **WHEN** the response is sent
- **THEN** it carries `error` `access_denied` and no `code`

### Requirement: Withdrawing consent ends the app's opaque access tokens
When a user withdraws consent to an app, the system MUST also remove the opaque access tokens that app holds for the user, so userinfo, introspection, tokeninfo and the GitHub API refuse them. Other users' tokens of the app MUST keep working.

#### Scenario: Opaque access token after withdrawal
- **GIVEN** the Google profile, a client `web` that asks for consent, and opaque access tokens of `web` for `alice` and for `bob`
- **WHEN** `alice` withdraws her consent to `web` on the account page
- **THEN** userinfo refuses `alice`'s token as `invalid_token`, and answers `bob`'s with 200
