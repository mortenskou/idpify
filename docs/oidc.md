# OpenID Connect and OAuth 2.0

The OpenID Connect and OAuth 2.0 features that have settings or rules worth knowing, from refresh tokens to logout.

- [Redirect URIs](#redirect-uris)
- [Refresh tokens](#refresh-tokens)
- [Consent](#consent)
- [Implicit and hybrid flows](#implicit-and-hybrid-flows)
- [Key-based clients](#key-based-clients)
  - [Keys from a URL](#keys-from-a-url)
- [Signed request objects](#signed-request-objects)
- [Pushed authorization requests](#pushed-authorization-requests)
- [Signed authorization responses (JARM)](#signed-authorization-responses-jarm)
- [Encrypted ID tokens and signed userinfo](#encrypted-id-tokens-and-signed-userinfo)
- [DPoP](#dpop)
- [Browser apps (CORS)](#browser-apps-cors)
- [APIs and token exchange](#apis-and-token-exchange)
- [Dynamic client registration](#dynamic-client-registration)
- [Device flow](#device-flow)
- [CIBA](#ciba)
- [Back-channel logout](#back-channel-logout)
- [Front-channel logout](#front-channel-logout)

The basics (discovery, the code flow with PKCE, userinfo, logout) need no setup and are listed under [Features](reference.md#features). These sections cover the parts with settings or rules worth knowing.

## Redirect URIs

A client's `redirect_uris` are compared exactly as registered, with one exception for native and command-line apps, which listen on a port the operating system picks (RFC 8252 section 7.3):

- **Loopback IP addresses, any port:** a registered `http` redirect URI on `127.0.0.1` or `[::1]` also matches the same URI with any other port, or none. Register `http://127.0.0.1/callback` and ask with `redirect_uri=http://127.0.0.1:53817/callback`. The answer goes to the URI as requested, and the token request must send that same `redirect_uri`, port included.
- **Everything else stays exact:** scheme, host, path and query must match as registered, and a URI with user information or a fragment never matches. `localhost` is not relaxed: register its port, or use `127.0.0.1` (RFC 8252 section 8.3 recommends the IP address).
- **At a provider's paths** the provider's own rule applies instead: see [Emulation profiles](profiles.md#loopback-redirect-uris).

Post-logout redirect URIs and the origins used for [CORS](#browser-apps-cors) are always compared exactly.

## Refresh tokens

A token response for a user carries a refresh token only when its granted scope includes `offline_access`, as in Entra ID, Okta and Auth0. Ask for `openid profile offline_access` to get one; `openid profile` gets ID and access tokens only. This holds for every grant that signs a user in: authorization code, refresh, [device](#device-flow), [CIBA](#ciba), the test-mode password grant and [`/test/token`](test-api.md), at the root and at every [profile](profiles.md) token path, except under the [Cognito profile](profiles.md#replacing-amazon-cognito), which has no `offline_access`, and the authorization code grant under the [Google profile](profiles.md#replacing-google-sign-in), which follows `access_type=offline` instead. The [Okta profile](profiles.md#replacing-okta) follows the rule, as Okta does. [On-behalf-of](#apis-and-token-exchange) follows it too, under every profile. Client credentials (no user), [RFC 8693 token exchange](#apis-and-token-exchange) and the [implicit and hybrid](#implicit-and-hybrid-flows) responses never carry one.

- **Rotation:** every refresh uses the token up and returns a new one, as long as the new scope still has `offline_access`. Under the [Entra profile](profiles.md#replacing-entra-id) the used one stays valid, as Entra's do. A refresh with a narrower `scope` that leaves `offline_access` out returns the narrower ID and access tokens and no refresh token, which ends the chain. MSAL and most libraries send `offline_access` on every refresh, so they keep theirs.
- **Consent:** for a client that [asks for consent](#consent), unchecking `offline_access` withholds the refresh token.
- **Disabled or deleted users:** disabling or deleting a user (admin UI or [test API](test-api.md)) removes their opaque access tokens, and while the user is disabled or deleted their refresh tokens are refused (`invalid_grant`, with the profile's own code where it has one) and introspection reports them `{"active": false}`. A deleted user's refresh tokens never work again. When a disabled user is enabled again, IdPify does what the emulated provider does: without a profile and under the [Cognito](profiles.md#replacing-amazon-cognito) and [Firebase](profiles.md) profiles the old refresh tokens stay ended (sign in again), as Cognito and Firebase revoke them at the disable; under the Entra, Okta, Auth0 and Google profiles they work again, as those providers keep them until an administrator revokes them. JWT access tokens stay valid until they expire, as everywhere, but userinfo refuses them and introspection reports them `{"active": false}` while the user is disabled or gone.
- **Password changes:** a user changing their password on the account page ends their other sessions (this browser stays signed in); an administrator setting it (admin form, [`PATCH /test/users/{username}`](test-api.md), or a start with a new password in the configuration file) ends all of them. The ended sessions' apps are told as at sign-out (back-channel and SAML SOAP logout; a start tells no one). Sign-ins the user has started but not finished (a password proved, the second factor still to come) end too, as they do when all sessions are revoked, the second factors are reset, or the user is disabled or deleted. Refresh tokens follow the profile: revoked for public clients under [Entra](profiles.md#replacing-entra-id), kept otherwise.
- **Revoking all of a user's sessions:** **Revoke all sessions** on the user's admin page, **Sign out everywhere** on the account page and [`POST /test/users/{username}/revoke-sessions`](test-api.md) revoke every refresh token issued to the user for good, under every profile, whatever happens to the user afterwards: confidential and public clients, [on-behalf-of](#apis-and-token-exchange) grants and Firebase toolkit tokens alike. A refresh gets 400 `invalid_grant` saying an administrator revoked the user's sessions, with `AADSTS50173` at the [Entra](profiles.md#replacing-entra-id) token paths and `TOKEN_EXPIRED` at the Firebase Secure Token path, and introspection reports exactly `{"active": false}`. The user's opaque access tokens are removed, so they are inactive too; JWT access and ID tokens stay valid until they expire, but [token exchange](#apis-and-token-exchange) refuses an access token issued before the revocation, as subject or actor token (400 `invalid_grant`; a token issued in the revocation's own second counts as before it). The user's unredeemed codes are removed, and device codes and CIBA requests the user approved but the client has not redeemed are denied (`access_denied`). A token request or authorization response running at the moment of the revocation does not escape it: it finishes first and is revoked with the rest, or it sees the revocation and is refused. Other users' tokens are not touched. After a password change or a disable, codes, device codes and CIBA requests the user approved before it stay redeemable for their short lifetime, as a redemption a moment earlier would have been.
- **No `prompt=consent` needed.** OpenID Connect Core section 11 says a server should ignore `offline_access` unless the request has `prompt=consent` or consent is ensured another way. IdPify honours it whenever it is granted: the consent page is that other way for clients that ask for consent, and a client that doesn't is treated as a first-party app. Entra ID, Okta and Auth0 do the same, and apps written for them never send `prompt=consent`.
- **Upgrading from an earlier version:** IdPify used to return a refresh token with every user token response. If your app or tests use refresh tokens, add `offline_access` to the scope they request (MSAL already does). `POST /test/token` needs `"scope": "openid offline_access"`. A refresh token persisted with [`sessions.persist`](configuration.md#sessions-across-restarts) before the upgrade whose scope lacks `offline_access` still works once; that response has no new refresh token.

## Consent

A client with `"consent": true` (in the configuration, or "Ask users for consent" in the admin UI) shows users a consent page after they have signed in: the app's name, what each requested scope gives it in plain words, and Allow or Decline. Clients that [registered themselves](#dynamic-client-registration) ask by default, like third-party apps; an administrator can turn it off.

- **Allow** stores the consent and the app gets its code. **Decline** sends `error=access_denied` (with `state` and `iss`) to the redirect URI, by query or form post as requested.
- **A choice per scope:** every requested scope except `openid` and the client's `required_scopes` has a checkbox, checked at first; those are fixed (`openid` reads "Sign you in"), and Decline is how to refuse them. Set `required_scopes` in the configuration or on the admin client form ("Required scopes") for scopes the app cannot work without. Allow grants `openid` (when requested) and the checked scopes, so an app can be tested against a user who keeps back `email` or an API scope. Allow with nothing left (no `openid` requested and every box unchecked) is a Decline.
- **What the app gets** is the granted scope, everywhere: the token response's `scope`, the ID token's and userinfo's claims (no `email` without `email`), the access token's `scope` and audience (an unchecked API scope is not granted; with no API scope left the access token is the app's own), implicit and hybrid responses, and the refresh token, which can't be widened. Unchecking `offline_access` ("Keep access when you are not using the app") withholds the refresh token, as [everywhere](#refresh-tokens).
- **In a test**, post the page's form yourself: `csrf`, `req`, `decision=allow`, `scope_choice=1` and one `scope` field per scope to grant. Scopes that were not requested are ignored. Without `scope_choice` (a script that only posts `decision=allow`) every requested scope is granted, as before.
- **Remembered per scope:** a later request whose scopes the user has all agreed to gets its code without the page. A request with a scope not agreed to asks again (also one the user unchecked before), and Allow records the answer for each scope shown: checked scopes are added, unchecked ones removed, others kept. `prompt=consent` always asks. `prompt=none` answers `consent_required` instead of showing the page.
- **Withdrawal:** the account page lists the apps the user allowed, with the scopes and date. Removing one also revokes the refresh tokens and opaque access tokens that app holds for the user, removes its codes not yet redeemed, and denies its device codes and CIBA requests the user approved but the app has not yet redeemed (the poll gets `access_denied`), so the app has to ask again. Deleting a client (on the admin page or through [registration management](#dynamic-client-registration)) removes every user's consent to it and ends the same things for every user, so a client created again with the same ID gets nothing from the old one's grants.
- **Without a browser:** the [password grant](test-api.md) is refused with `invalid_grant` for an app the user has not agreed to (sign in through the browser once), as in Entra ID. `/test/token` skips consent.
- Consents are kept with the user in `store.json`. `seed_mode: "overwrite"` keeps them, like passkeys; `/test/reset` removes them.

## Claims parameter

An authorization request can ask for single claims with the `claims` parameter ([OpenID Connect Core 5.5](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter)): a JSON object whose `id_token` and `userinfo` members name the claims for the ID token and for the userinfo answer, each `null` or an object with `essential`, `value` and `values`. It works at `/authorize`, in [pushed requests](#pushed-authorization-requests) and in [request objects](#signed-request-objects) (as an object there), and discovery says `claims_parameter_supported: true`.

```
claims={"id_token":{"email":null,"acr":{"essential":true,"values":["mfa"]}},"userinfo":{"name":null}}
```

- **Claims IdPify holds:** `name`, `preferred_username`, `email`, `email_verified` and `groups` go where they are asked for, also without the scope that normally carries them (`scope=openid` is enough for `email`). Custom claims and the token claims (`sub`, `auth_time`, `amr`, …) are there as always. A claim IdPify does not hold is ignored, essential or not, as the specification says.
- **`acr`:** an essential `acr` whose `value` or `values` include `mfa` but not `1fa` requires a second factor, as `acr_values=mfa` does. Essential values that include neither (`urn:gold`) get `error=access_denied` before anyone signs in. A voluntary `acr` changes nothing.
- **`sub`:** a requested `sub` `value` that is not the signed-in user's subject gets `error=access_denied`, and no code.
- **Refresh:** a refreshed ID token carries the same claims; userinfo adds them for each access token issued to the sign-in. After a restart, access tokens still work at userinfo but without the added claims (refreshed ones have them again).
- **Errors:** a `claims` value that is not such an object (`{"id_token": []}`, `"essential": "yes"`) gets `error=invalid_request` at the redirect URI.
- **Consent:** for a client that asks for [consent](#consent), each claim beyond the granted scopes gets its own line on the consent page ("Your email address", posted as `scope=claim:email`), checked at first. An unchecked claim is not issued; a granted one is remembered with the scopes, so the same request does not ask again.
- **Reach per client:** `claims_parameter` (configuration, admin form "Claims parameter", [test API](test-api.md)) is `claims` (the default: as above) or `scopes`, which issues a requested claim only when a granted scope covers it: the parameter then decides where a claim goes (ID token or userinfo), never whether, and asks nothing on the consent page.
- **Emulated providers' paths** ignore the parameter and their discovery says `false`, as most of those providers do. Keycloak has the parameter, but its realm paths in IdPify don't read it yet (see [limitations](limitations.md)); use IdPify's own paths to test it.

## Implicit and hybrid flows

Older apps get tokens straight from the authorization endpoint: single-page apps built on the OpenID Connect implicit flow, ASP.NET OWIN/Katana middleware, and apps set up with Entra ID's "Implicit grant and hybrid flows" switches. IdPify supports them so these apps can be tested, but only for clients that are set up for them.

**Why they are deprecated.** Tokens in a URL fragment end up in browser history, can leak through referrers and logs, and can't be bound to the app that asked. The OAuth 2.0 Security BCP (RFC 9700) advises against them and OAuth 2.1 drops them. For new apps use the code flow with PKCE.

**Turning them on.** Two switches per client, like Entra ID's: `implicit_id_token` ("Allow ID tokens" on the admin client form) and `implicit_access_token` ("Allow access tokens"). A response type that returns an ID token needs the first, one that returns an access token the second. Otherwise the client gets `unauthorized_client`.

| `response_type` | Returned from `/authorize` | Needs |
|---|---|---|
| `code` | code | nothing |
| `id_token` | ID token | ID tokens |
| `id_token token` | ID token, access token | both |
| `code id_token` | code, ID token | ID tokens |
| `code token` | code, access token | access tokens |
| `code id_token token` | code, ID token, access token | both |

The words may come in any order. `token` alone and `none` are `unsupported_response_type`.

- **Response modes:** every type but `code` answers in the redirect URI's fragment by default, errors included. `response_mode=query` is refused for them (`invalid_request`, in the fragment), because tokens must not go in a query string. `form_post` works for all types, and `fragment` also for `code`.
- **Requests:** a type with `id_token` needs a `nonce` and the `openid` scope (`invalid_request` otherwise). A public client needs PKCE only when the type has `code`. Sign-in, step-up, `prompt`, `max_age`, `acr_values` and consent work as in the code flow.
- **Tokens:** the ID token carries the `nonce`, `at_hash` when an access token comes with it, and `c_hash` when a code does. The access token is the one the token endpoint would issue, with `token_type`, `expires_in` and `scope`. No refresh token comes from `/authorize`. A code from a hybrid response is redeemed at `/token` as usual.
- **Faults:** the client's fault applies to tokens from `/authorize` as it does at `/token`. `wrong_hash` puts a wrong `at_hash` and `c_hash` in the ID token, at both endpoints, to test that your app checks them.
- **Registration:** with [dynamic client registration](#dynamic-client-registration) an app registers the types in `response_types` together with the `implicit` grant type, which turns on the switches those types need. A type with `code` also needs `authorization_code`.

Discovery lists all six response types, the `fragment` mode and the `implicit` grant, whatever the clients allow.

## Key-based clients

Apps built for FAPI, Open Banking or Entra ID certificate credentials authenticate with a JWT signed by their private key instead of a secret (`private_key_jwt`, RFC 7523). IdPify keeps only the public keys, as an inline JWK set per client or the URL it publishes them at ([below](#keys-from-a-url)): in `config.json` (`jwks` or `jwks_uri`), on the admin client form ("Public keys" or "Public keys URL"), or in [registration](#dynamic-client-registration). Keys must be RSA of 2048 to 8192 bits, EC P-256 or P-384, or OKP Ed25519; a set with a private part, an RSA key under 2048 or over 8192 bits, another curve, `use` `enc` or a repeated `kid` is refused with an error naming the key and the rule.

**A key client.** Set `token_endpoint_auth_method` to `private_key_jwt` (client type "Private key JWT" on the admin form). Such a client has no secret, and a secret sent for it is refused. Secret clients may hold keys too, for request objects.

```json
{"client_id": "api", "redirect_uris": ["http://localhost:3000/cb"], "token_endpoint_auth_method": "private_key_jwt",
 "jwks": {"keys": [{"kty": "RSA", "kid": "key-1", "n": "...", "e": "AQAB"}]}}
```

### Keys from a URL

Apps that publish their keys, and rotate them by publishing a new set, can name the URL instead: `"jwks_uri": "https://app.example/.well-known/jwks.json"` (an absolute http or https URL without user info or a fragment; a client has `jwks` or `jwks_uri`, never both).

- **When:** IdPify fetches the set the first time it needs it (an assertion or a request object), not at startup.
- **How:** a GET with a 5-second timeout that follows no redirects and reads at most 64 KiB. Only status 200 with a set that passes the rules for inline keys is used.
- **Caching:** the set is kept for 5 minutes; a later fetch that fails or gives a refused set (an empty one included) ends it, so a key the app stopped publishing does not keep working. A JWT signed with a key that isn't in it (an unknown `kid`, or no key that verifies) makes IdPify fetch again, at most once every 10 seconds per client, so an app's own key rotation works as with hosted providers. `/test/reset` forgets every fetched set.
- **Failures:** the app gets `invalid_client` (or `invalid_request_object`) with one description whatever went wrong, so the endpoint can't be used to probe other hosts. The reason (status, connection error, a refused key) is in IdPify's log and on the client's admin page, with the time of the last fetch.

**Making a key and an assertion.** With `openssl` and a few lines of Python (`cryptography` package):

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out client.key
```

```python
import base64, json, time, uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
key = serialization.load_pem_private_key(open("client.key", "rb").read(), None)
n = key.public_key().public_numbers()
print(json.dumps({"keys": [{"kty": "RSA", "kid": "key-1", "n": b64(n.n.to_bytes(256, "big")), "e": "AQAB"}]}))  # the jwks

header = {"alg": "RS256", "kid": "key-1", "typ": "JWT"}
claims = {"iss": "api", "sub": "api", "aud": "http://localhost:8080", "jti": str(uuid.uuid4()), "exp": int(time.time()) + 300}
si = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
print(si + "." + b64(key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())))  # the assertion
```

```sh
curl -s http://localhost:8080/token -d grant_type=client_credentials \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer -d client_assertion=<assertion>
```

The assertion is accepted at `/token`, `/introspect`, `/revoke`, `/device_authorization` and `/par` (and the Entra tenant token path):

- **Signature:** RS256, RS384, RS512, PS256 (salt as long as the hash), ES256 or ES384 (the raw `r||s` form, 64 or 96 bytes, not DER) or EdDSA (Ed25519), with a key of the client's set: the one the header's `kid` names, or any key that fits when there is no `kid`. The algorithm must fit the key type and the key's own `alg` when it has one. `none`, HMAC, other algorithms, `crit`, and keys or key URLs in the header (`jwk`, `jku`, `x5c`, `x5u`) are refused.
- **Claims:** `iss` and `sub` are the client ID (and equal `client_id` when the request has one); `aud` is, or is an array holding, the issuer or the URL of the endpoint called; `exp` is in the future and at most an hour ahead; `nbf` and `iat`, when present, are not in the future; `jti` is present. 30 seconds of clock skew are allowed.
- **Replay:** a `jti` is used once per client until its assertion expires, whether or not the request succeeded. Used `jti`s live in memory: a restart or `/test/reset` forgets them. An assertion with a bad signature uses up nothing.
- **Errors:** every refusal is 401 `invalid_client`, with an `error_description` naming the failing rule. An assertion together with a secret is refused too.

### Secret-signed assertions

Apps built for Okta (and other providers that offer it) can authenticate with an assertion MACed with their client secret instead of sending the secret (`client_secret_jwt`, OpenID Connect Core section 9). Set `token_endpoint_auth_method` to `client_secret_jwt` (client type "Client secret JWT" on the admin form, or in [registration](#dynamic-client-registration)). The client keeps a secret of at least 32 characters, as HS256 needs a 256-bit key (the admin form and registration generate one; a shorter one is replaced when the admin form changes the type), and the secret itself is refused at the token endpoint.

```json
{"client_id": "hs", "redirect_uris": ["http://localhost:3000/cb"], "token_endpoint_auth_method": "client_secret_jwt",
 "client_secret": "a-secret-of-at-least-32-characters-0123"}
```

The assertion is HS256 keyed with the secret, with the claims, replay rule and endpoints above; a `kid` is ignored. Other algorithms (`none`, `HS384`, `HS512`, `RS256`), and `crit` or key members in the header, are refused. A `private_key_jwt` client can never use an HMAC assertion, and a client with the default method can't use either kind. Discovery lists `client_secret_jwt`, and HS256 in `token_endpoint_auth_signing_alg_values_supported`.

```python
import base64, hashlib, hmac, json, time, uuid
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
claims = {"iss": "hs", "sub": "hs", "aud": "http://localhost:8080", "jti": str(uuid.uuid4()), "exp": int(time.time()) + 300}
si = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps(claims).encode())
print(si + "." + b64(hmac.new(b"a-secret-of-at-least-32-characters-0123", si.encode(), hashlib.sha256).digest()))
```

## Signed request objects

A client with keys can send its authorization request as a JWT signed with one of them (JAR, RFC 9101), by value (`/authorize?client_id=api&request=<jwt>`) or [by reference](#request-objects-by-reference) at a URL it registered. The object's claims are the request parameters (`response_type`, `redirect_uri`, `scope`, `state`, `nonce`, ...), and only they are used: parameters outside the object, other than `client_id`, are ignored.

- **Checks:** signed as an [assertion](#key-based-clients) is (same algorithms and key rules), `aud` is or holds the issuer, `iss` and `client_id`, when present, are the client ID, `exp` and `nbf`, when present, are valid, and the object holds no `request` or `request_uri`. Request objects have no replay check.
- **Errors:** a failing object, or one from a client without keys, sends the client `invalid_request_object` at the redirect URI given outside the object, without a sign-in page. When the outer parameters name no registered redirect URI (and the client has several), the answer is a 400 page.
- **Requiring them:** `require_signed_request_object` ("Require signed request objects" on the admin form) makes a plain request `invalid_request`.
- **`request_uri`** works for one that [`/par`](#pushed-authorization-requests) issued and for one of the client's [registered request URIs](#request-objects-by-reference); any other gets `invalid_request_uri` and is never fetched. Encrypted request objects are not supported.

Discovery lists `private_key_jwt`, `token_endpoint_auth_signing_alg_values_supported` (`["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA","HS256"]`, HS256 for [secret-signed assertions](#secret-signed-assertions)) and `request_object_signing_alg_values_supported` (`["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]`), `request_parameter_supported: true`, `request_uri_parameter_supported: true` and `require_request_uri_registration: true`.

### Request objects by reference

The app publishes its signed request object at a URL and sends the browser to `/authorize?client_id=api&request_uri=<that URL>`. IdPify fetches it only when the URL is one of the client's registered request URIs: `request_uris` in the configuration, "Request object URLs" on the admin form, the test API's client settings or [dynamic registration](#dynamic-client-registration).

```json
{"client_id": "api", "redirect_uris": ["https://app.example/cb"], "jwks_uri": "https://app.example/jwks.json",
 "token_endpoint_auth_method": "private_key_jwt", "request_uris": ["https://app.example/request.jwt"]}
```

- **Matching:** the `request_uri` must equal a registered one exactly, fragment included; the fragment (OIDC lets it hold a hash of the content) is never sent. Each registered URL is an absolute `http` or `https` URL without user info.
- **Fetching:** a GET at every use, so a changed object counts at once; no redirects, the outbound timeout (5 seconds, as for back-channel logout), status 200 and at most 64 KiB. The body, trimmed of white space, is the request object; its content type is not checked. It is then checked exactly as a `request` passed by value, `require_signed_request_object` included.
- **Errors:** an unregistered `request_uri` is `invalid_request_uri` and is not fetched. A fetch that fails is `invalid_request_uri` with one description; the reason (status, size, timeout, redirect) is in the log. A fetched object that fails its checks is `invalid_request_object`.
- **Emulated providers:** their authorization paths take only a `request_uri` from `/par` and refuse every other, registered or not, as those providers do; their discovery documents keep `request_uri_parameter_supported: false`.

IdPify fetches only URLs registered for the client, never a URL the request alone names; with [dynamic registration](#dynamic-client-registration) on, an app can register any URL, as it can for `jwks_uri`.

## Pushed authorization requests

A client can post its authorization request to `/par` (PAR, RFC 9126) and send the browser to `/authorize` with only `client_id` and the `request_uri` it gets back:

```sh
curl -s -u web:web-secret http://localhost:8080/par -d response_type=code \
  -d redirect_uri=http://localhost:3000/callback -d scope=openid -d state=xyz -d code_challenge=<challenge> -d code_challenge_method=S256
# → 201 {"request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 60}
# then: /authorize?client_id=web&request_uri=urn:ietf:params:oauth:request_uri:...
```

- **Authentication:** as at the token endpoint: a secret (HTTP Basic or the body), `client_id` alone for a public client, or a [`private_key_jwt` assertion](#key-based-clients) whose `aud` may be the issuer or `{issuer}/par`. A failure is 401 `invalid_client`.
- **Checks:** the request is checked as `/authorize` checks it, by the same code, when it is pushed and again when it is used, so a client changed in between gets the current rules. Errors are 400 JSON: `invalid_request` (redirect URI not registered, missing PKCE for a public client, a `request_uri` parameter, a `client_id` other than the authenticated client), `unsupported_response_type`, `unauthorized_client`, `invalid_request_object`.
- **Request objects:** a pushed request may be a [signed request object](#signed-request-objects) in `request`; it is verified at the push, and a pushed object satisfies `require_signed_request_object`.
- **Using the `request_uri`:** only the pushed parameters count; other parameters on `/authorize` are ignored. A `request_uri` works once (also when the sign-in is abandoned), for 60 seconds, and only with the `client_id` that pushed it. Anything else sends the client `invalid_request_uri` at the redirect URI on `/authorize` (or its only registered one), without a sign-in page; with no registered redirect URI to use, the answer is a 400 page. Pushed requests live in memory: a restart or `/test/reset` forgets them.
- **Requiring PAR:** `require_pushed_authorization_requests` (in the configuration, as "Require pushed authorization requests" on the admin form, or in registration) makes every authorization request that was not pushed `invalid_request`, a request object sent straight to `/authorize` included.

Discovery lists `pushed_authorization_request_endpoint` (`{issuer}/par`, also under the Entra profile, which has no tenant path for it) and `require_pushed_authorization_requests: false`. A pushed request cannot carry `request_uri` (RFC 9126); [request objects by reference](#request-objects-by-reference) are sent to `/authorize`.

## Signed authorization responses (JARM)

FAPI apps and some OAuth libraries ask for the authorization response as a signed JWT (JARM, "JWT Secured Authorization Response Mode"), so the redirect back from IdPify cannot be forged or swapped:

```sh
# The browser goes to:
http://localhost:8080/authorize?client_id=web&redirect_uri=http://localhost:3000/callback&response_type=code&scope=openid&state=xyz&response_mode=query.jwt
# and comes back with one parameter:
http://localhost:3000/callback?response=eyJhbGciOiJSUzI1NiIsImtpZCI6...
# whose claims are {"iss": "http://localhost:8080", "aud": "web", "exp": ..., "iat": ..., "code": "...", "state": "xyz"}
```

- **Modes:** `query.jwt`, `fragment.jwt` and `form_post.jwt` put `response` in the query, the fragment, or a page that posts it; `jwt` is `query.jwt` for `response_type=code` and `fragment.jwt` for the [implicit and hybrid types](#implicit-and-hybrid-flows). `query.jwt` with a type that returns tokens is refused (`invalid_request`, sent as `fragment.jwt`), as the JWT is signed but not encrypted.
- **Claims:** `iss`, `aud` (the client ID), `iat`, `exp` (ten minutes later) and the response parameters as they would otherwise be sent (`code`, `state`, `access_token`, `token_type`, `expires_in` as a string, `id_token`, `scope`). Check the signature with the JWKS, then `iss`, `aud` and `exp`, before you read the code.
- **Errors** are signed too (`error`, `error_description`, `state`), once the client and redirect URI are known. An unknown client or unregistered redirect URI is a 400 page, as without JARM.
- **Algorithm:** `authorization_signed_response_alg` per client (config, admin form "Authorization response algorithm", [registration](#dynamic-client-registration), the test API), RS256 by default, any [enabled algorithm](signing-keys.md#signing-algorithms) but HS256. `/par` and [request objects](#signed-request-objects) take the modes as `/authorize` does.
- **Faults:** `jarm_expired`, `jarm_wrong_audience`, `jarm_wrong_issuer`, `jarm_bad_signature` and `jarm_alg_none` break only the response JWT; see [Faults](faults.md#faults-and-what-your-app-must-do).

Discovery lists the four modes in `response_modes_supported` and `authorization_signing_alg_values_supported` (the enabled algorithms but HS256). No emulated provider offers JARM, so their paths (Entra's tenant paths, Okta's, Cognito's, Google's) refuse the modes as an unsupported `response_mode`, and their discovery documents leave both out; IdPify's own `/authorize` keeps them under every profile.

## Encrypted ID tokens and signed userinfo

Apps built for Keycloak, Ping, Connect2id or regulated profiles may ask for ID tokens encrypted to their own key, and for userinfo as a signed JWT (OpenID Connect Core 10.2 and 5.3.2). Per client:

```json
{"client_id": "web", "jwks": {"keys": [{"kty": "RSA", "use": "enc", "kid": "app-enc", "n": "...", "e": "AQAB"}]},
 "id_token_encrypted_response_alg": "RSA-OAEP-256", "id_token_encrypted_response_enc": "A256GCM",
 "userinfo_signed_response_alg": "ES256"}
```

- **Encrypted ID tokens:** every ID token, from `/token` and from the [authorization endpoint](#implicit-and-hybrid-flows), is signed as usual and then encrypted as a compact JWE (five parts, `cty` `JWT`, the key's `kid`) to the client's RSA key with `use` `enc`. Decrypt it with your private key, then verify the inner token as always. `id_token_encrypted_response_alg` is `RSA-OAEP` or `RSA-OAEP-256`; `id_token_encrypted_response_enc` is `A128CBC-HS256` (the default), `A256CBC-HS512`, `A128GCM` or `A256GCM`. Access, refresh and logout tokens are not encrypted.
- **The key** is an RSA key with `use` `enc` in the client's `jwks` or at its [`jwks_uri`](#keys-from-a-url). It only ever encrypts: an assertion or request object signed with it is refused. With inline keys a set without such a key is refused when the client is saved; with `jwks_uri` the token request answers 500 `server_error` when the keys can't be fetched or have none.
- **Signed userinfo:** with `userinfo_signed_response_alg`, `/userinfo` answers `Content-Type: application/jwt`, a JWT signed with that algorithm (any [enabled algorithm](signing-keys.md#signing-algorithms) but HS256) holding the usual claims plus `iss` and `aud` (the client ID). Without it, userinfo is JSON.
- **Settings** are in the configuration, the admin client form ("Userinfo response", "ID token encryption", "Content encryption"), [registration](#dynamic-client-registration) and the test API's client call.
- **Faults:** `id_token_unencrypted` (a plain signed ID token although encryption is set), `id_token_wrong_key` (encrypted to another key under the client's `kid`), `userinfo_unsigned` (JSON although a JWT is set) and `userinfo_bad_signature`; see [Faults](faults.md#faults-and-what-your-app-must-do).

Discovery lists `userinfo_signing_alg_values_supported`, `id_token_encryption_alg_values_supported` and `id_token_encryption_enc_values_supported`. No emulated provider offers either feature, so their paths (Entra's tenant paths, Okta's, Google's and the others) issue plain ID tokens and JSON userinfo, and their discovery documents leave the three out.

## DPoP

DPoP (RFC 9449) binds an access token to a key the client holds, so a stolen token is useless without the key. Clients that send a `DPoP` header get bound tokens; clients that don't see no change at all.

**A proof** is a JWT in the `DPoP` header of each request, signed with the client's key, which it carries in its own header:

- header: `typ` `dpop+jwt`, `alg` `RS256`, `PS256`, `ES256`, `RS384`, `RS512`, `ES384` or `EdDSA`, and `jwk`, the public key: RSA of 2048 to 8192 bits, EC P-256 or P-384, or OKP Ed25519, without private parts. `none`, HMAC, an algorithm that does not fit the key, `jku`, `x5c`, `x5u` and `crit` are refused; `kid` is ignored.
- claims: `jti` (unique), `htm` (the request's method), `htu` (the URL called, without query and fragment; scheme and host in any case, a default port the same as none), `iat` (within 60 seconds of IdPify's clock, either way), and at userinfo `ath`, the base64url SHA-256 of the access token. A `jti` can be used once; used ones are remembered for two minutes, in memory.
- one `DPoP` header per request. Anything else at the token endpoint is 400 `invalid_dpop_proof`, with an `error_description` naming the rule, and no token. A bad proof never uses up a code or refresh token.

```python
import base64, hashlib, json, time, uuid
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
key = ec.generate_private_key(ec.SECP256R1())
n = key.public_key().public_numbers()
jwk = {"crv": "P-256", "kty": "EC", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
jkt = b64(hashlib.sha256(json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode()).digest())  # RFC 7638

def proof(method, url, access_token=None, nonce=None):
    claims = {"jti": str(uuid.uuid4()), "htm": method, "htu": url, "iat": int(time.time())}
    if access_token:
        claims["ath"] = b64(hashlib.sha256(access_token.encode()).digest())
    if nonce:
        claims["nonce"] = nonce
    si = b64(json.dumps({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}).encode()) + "." + b64(json.dumps(claims).encode())
    r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
    return si + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))  # r||s, not DER
```

```sh
curl -s -u web:web-secret http://localhost:8080/token -d grant_type=client_credentials \
  -H "DPoP: <proof('POST', 'http://localhost:8080/token')>"
# → {"access_token": "...", "token_type": "DPoP", "expires_in": 3599}
curl -s http://localhost:8080/userinfo -H "Authorization: DPoP <access token>" \
  -H "DPoP: <proof('GET', 'http://localhost:8080/userinfo', access_token)>"
```

- **Bound tokens:** with a valid proof, the access token carries `cnf: {"jkt": "<thumbprint>"}` (the RFC 7638 SHA-256 thumbprint of the proof key) and the response says `token_type` `DPoP`. This holds for the authorization code, refresh token, client credentials, device code, token exchange (the new token is bound to the requesting API's own key; the subject token's `cnf` is not checked) and password grants, at the root and every [profile](profiles.md) token path whose provider has DPoP (Okta's and Auth0's; with `htu` the URL called). Entra's, Cognito's and Google's paths ignore a proof and issue `Bearer` tokens, as those providers do. The ID token never has `cnf`. Introspection shows `cnf` too, so a test can see which tokens are bound.
- **Requiring DPoP:** `dpop_bound_access_tokens` (in the configuration, as "Require DPoP" on the admin form, or in [registration](#dynamic-client-registration)) makes a token request without a proof `invalid_dpop_proof`, and an authorization request whose response type returns an access token (`token` in it) `invalid_request`: tokens from the authorization endpoint cannot be bound. `code id_token` stays allowed.
- **Binding the code:** an authorization request may carry `dpop_jkt`, the thumbprint of the key the client will use. The code then works only with a proof signed by that key; another key or no proof is `invalid_grant` and uses the code up, as a wrong PKCE verifier does. A `dpop_jkt` that is not 43 base64url characters sends the client `invalid_request`.
- **Pushed requests:** a [pushed request](#pushed-authorization-requests) may carry `dpop_jkt`, or a `DPoP` proof on the push itself (`htm` `POST`, `htu` `{issuer}/par`), which binds the code to that key. Both together must name the same key, else 400 `invalid_dpop_proof` and no `request_uri`.
- **Refresh tokens:** a refresh token issued to a public client with a proof is bound to that key: it works only with a proof of the same key (and the new refresh token is bound again); another key or no proof is `invalid_grant` and uses it up. Confidential clients' refresh tokens are not bound, as RFC 9449 says: the client authenticates anyway, so a proof only binds the new access token. Bound refresh tokens keep their key across restarts with [`sessions.persist`](configuration.md#sessions-across-restarts).
- **Userinfo:** send a bound token as `Authorization: DPoP <token>` (the scheme in any case) with a proof for that request (`htm` `GET` or `POST`, `htu` `{issuer}/userinfo`, `ath`) signed by the bound key. A failed proof is 401 with `WWW-Authenticate: DPoP error="invalid_dpop_proof", ..., algs="RS256 PS256 ES256 RS384 RS512 ES384 EdDSA"`. A bound token sent as `Bearer` (header or body) is 401 `invalid_token`, and so is an unbound token sent with the `DPoP` scheme. A request without a token gets two challenges: `Bearer` and `DPoP algs="…"` with the same list.
- **Nonces:** `dpop_nonce` (configuration, or "Require DPoP nonces" on the admin form) makes the token endpoint and userinfo refuse this client's proofs without a nonce IdPify issued: 400 `use_dpop_nonce` at the token endpoint, 401 with `error="use_dpop_nonce"` at userinfo, each with a fresh `DPoP-Nonce` header. The client is expected to make a new proof with that value in `nonce` and send the request again; the code or refresh token is not used up by the first try. Successful DPoP answers carry a new `DPoP-Nonce` as well. A nonce is accepted, any number of times, for five minutes. `/par` does not ask for nonces.
- **Faults:** with a proof, `dpop_wrong_jkt` gives a `DPoP` access token whose `cnf.jkt` is another key's (43 characters, one changed), and `dpop_no_cnf` one with no `cnf` at all. An API that receives either must refuse it: the proof's key does not match `cnf.jkt`, or a `DPoP` token without `cnf` is not bound. IdPify's userinfo refuses both with 401. Without a proof these faults change nothing.
- **Test API:** [`/test/token`](test-api.md) with `dpop_jkt` returns a bound token, for API tests in CI without a browser (and binds a public client's refresh token).
- **Memory:** used `jti`s and issued nonces live in memory: a restart or `/test/reset` forgets them.

Discovery lists `dpop_signing_alg_values_supported` (`["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]`) at the root and in the Okta and Auth0 profiles' discovery; Entra's, Cognito's and Google's leave it out.

## Mutual TLS

Mutual TLS (RFC 8705) lets a client authenticate with the TLS client certificate it presents on the connection, and binds access tokens to that certificate. It needs https and `tls.client_certificates` (see [Configuration](configuration.md)): IdPify then asks every connection for a certificate on the same port, never requires one, and checks it only for the clients that use it, so browsers and other clients see no change.

```json
"tls": {"self_signed": true, "client_certificates": true, "client_ca": "/etc/idpify/client-ca.pem"},
"clients": [
  {"client_id": "svc", "redirect_uris": ["https://svc.example/cb"], "token_endpoint_auth_method": "tls_client_auth",
   "tls_client_auth_subject_dn": "CN=svc,O=Example", "tls_client_certificate_bound_access_tokens": true}
]
```

- **`tls_client_auth`:** a certificate issued by a CA in `tls.client_ca` (a PEM file of CA certificates; without it the method is refused at start). The chain is built from the presented certificates to those CAs only, the certificate must allow client authentication (or not restrict its use), and its validity is checked on IdPify's clock, so the [test clock](test-api.md#test-clock) can expire it. The client names what the certificate must hold with exactly one of `tls_client_auth_subject_dn` (the subject in RFC 4514 form, such as `CN=svc,O=Example`; attribute names in any case, spaces around `,` and `=` ignored, values compared exactly, the order as written in RFC 4514, which lists the most specific part first), `tls_client_auth_san_dns` (in any case), `tls_client_auth_san_uri`, `tls_client_auth_san_ip` (IPv4 or IPv6, in any form) or `tls_client_auth_san_email`.
- **`self_signed_tls_client_auth`:** the certificate must be exactly the first certificate of the `x5c` of one of the client's keys (`jwks` or `jwks_uri`); no CA is involved, and expiry is not checked, as RFC 8705 leaves that to the registration. A key's `x5c` must hold that key's public key, or the key set is refused.
- **Refusals:** both methods have no client secret; a request that also sends one, presents no certificate, or presents one that fails a check is 401 `invalid_client`, with an `error_description` naming the reason (expired, not from a trusted CA, another subject, not a registered certificate). Every endpoint that authenticates clients takes both methods: the token endpoint, introspection, revocation, PAR, device authorization and CIBA.
- **Bound tokens:** `tls_client_certificate_bound_access_tokens` makes every token request of the client need a certificate (any client, whatever its authentication method; 400 `invalid_request` without one), and binds its access tokens to it: they carry `cnf: {"x5t#S256": "<thumbprint>"}`, the base64url SHA-256 of the certificate's DER bytes, at every grant. `token_type` stays `Bearer`. A public client's refresh token is bound too: it works only over a connection with the same certificate, and another certificate or none is `invalid_grant` and uses it up, as with [DPoP](#dpop). Response types that return an access token from the authorization endpoint are refused with `invalid_request`, as those tokens can't be bound. Opaque access tokens (under the [Auth0 profile](profiles.md#replacing-auth0)) keep the binding, which introspection shows as `cnf`.
- **Userinfo:** a bound token works only over a connection that presents the bound certificate; anything else is 401 `invalid_token`. Your API checks the same: the thumbprint of the certificate on its connection must equal `cnf.x5t#S256`.
- **Faults:** for a bound token, `mtls_wrong_x5t` gives an access token whose `cnf.x5t#S256` names another certificate (43 characters, one changed), and `mtls_no_cnf` one with no `cnf` at all. An API that receives either must refuse it. Without a bound token these faults change nothing.
- **Test API:** [`/test/token`](test-api.md) with `x5t_s256` (a thumbprint) returns a token bound to that certificate.
- **Registration and the admin form:** [dynamic registration](#dynamic-client-registration) takes both methods and the RFC 8705 members, and the admin client form offers them as client types, with the certificate subject and "Certificate-bound access tokens", when client certificates are on.
- **At a provider's paths:** only the [Keycloak profile](profiles.md#replacing-keycloak) offers mTLS at its realm paths, as Keycloak does. The other profiles' paths refuse an mTLS client (401 `invalid_client`) and a bound-token client (400 `invalid_request`), and their discovery lists neither; IdPify's root paths keep both under every profile.
- **Behind a proxy:** IdPify reads the certificate from its own TLS connection. A proxy that ends TLS in front of it hides the certificate, so mTLS needs IdPify to serve https itself.

Discovery lists `tls_client_auth` (only with `tls.client_ca`) and `self_signed_tls_client_auth` in `token_endpoint_auth_methods_supported`, and `tls_client_certificate_bound_access_tokens: true`, only when client certificates are on. The endpoints are the same as without mTLS, so there are no `mtls_endpoint_aliases`.

## FAPI 2.0

A client with `fapi` follows the [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html), the profile for open banking and other high-value APIs: `"fapi": "2.0"`, or `"2.0-message-signing"` for the [Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) profile on top. Set it in the configuration, as "FAPI 2.0" on the admin form, or through the [test API](test-api.md); registration does not set it. Other clients are not affected, so an app can be tested against a FAPI client and an ordinary one on the same server. [`examples/oidc-fapi2`](../examples/oidc-fapi2/) is a Message Signing client in Go.

**The client** must fit the profile. The configuration, the admin form, the test API and the start (for a client in the store) refuse one that doesn't, naming the setting:

- confidential, authenticating with `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth` (no secret), without the implicit switches;
- an https issuer (`tls.cert`, or `tls.self_signed` for local tests), and redirect URIs that are https, or http on `127.0.0.1` or `[::1]` for a native app (RFC 8252; not `localhost`);
- `id_token_signed_response_alg` and `access_token_signed_response_alg` set to PS256, ES256 or EdDSA (enabled in `signing.algorithms`), and `userinfo_signed_response_alg` too when set; under Message Signing also `authorization_signed_response_alg`.

**What IdPify then requires** of the client's requests:

- **Pushed requests only.** An authorization request must come from [`/par`](#pushed-authorization-requests): plain `/authorize` parameters are `invalid_request`. The push needs `response_type=code` (nothing else), `redirect_uri`, and PKCE with `code_challenge_method=S256`; otherwise 400 `invalid_request`. The authorization response carries `iss` (RFC 9207), and codes live 60 seconds and work once, as for every client.
- **Client assertions** signed with PS256, ES256 or EdDSA, whose `aud` is the issuer as a single string (not the endpoint's URL, not an array); else 401 `invalid_client`. A secret is refused even when someone gave the client one by hand.
- **Sender-constrained tokens.** Every token request needs a [DPoP](#dpop) proof (signed with PS256, ES256 or EdDSA) or a TLS client certificate on the connection ([mutual TLS](#mutual-tls); any FAPI client that presents one gets `cnf.x5t#S256`). Without either: 400 `invalid_request`, and nothing is used up. This holds for the authorization code, refresh token and client credentials grants.
- **No other grants.** The password grant, the device flow and CIBA are 400 `unauthorized_client`. An API whose access tokens are signed with an algorithm outside the three (its `access_token_signed_response_alg`, RS256 by default) is `invalid_scope`.
- **Refresh tokens are not rotated** (the profile forbids rotation except in special cases): a refresh answers without a new `refresh_token`, and the same one keeps working until it expires or is revoked. An app tested only with FAPI clients never meets rotation, which ordinary clients and most providers do; test that with an ordinary client as well.
- **Message Signing** adds: the push must be a signed [request object](#signed-request-objects) in `request` (else 400 `invalid_request_object`), signed with PS256, ES256 or EdDSA, with `aud` naming the issuer, `nbf` at most 60 minutes in the past and `exp` at most 60 minutes after `nbf` (`typ` `oauth-authz-req+jwt` is accepted); and the response mode must be [JARM](#signed-authorization-responses-jarm) (`jwt`, `query.jwt`, `fragment.jwt` or `form_post.jwt`), else `invalid_request`.

[Emulation profiles'](profiles.md) paths refuse a FAPI client with `unauthorized_client`: IdPify does not emulate the providers' own FAPI features. IdPify's own paths keep working under every profile.

To test an app's check of the authorization response's `iss`, give a client (FAPI or not) the fault `authz_no_iss` or `authz_wrong_iss`; see [Faults](faults.md#faults-and-what-your-app-must-do).

## Browser apps (CORS)

Single-page apps on another origin (MSAL.js, oidc-client-ts, auth0-spa-js, Okta Auth JS and the like) call some endpoints with `fetch()`. IdPify answers their CORS requests, for every client and with nothing to turn on:

- **Which endpoints:** the token endpoint, userinfo (`GET` and `POST` only), `/revoke`, `/introspect`, `/par`, `/device_authorization` (with the device flow on), `/jwks` and discovery, and the [emulation profile's](profiles.md) paths for the same endpoints (such as Entra's `/{tenant}/oauth2/v2.0/token`). The Firebase [Identity Toolkit paths](profiles.md#signing-in-with-the-firebase-client-sdks) have a policy of their own: only the toolkit client's origins. Pages (`/authorize`, `/login`, `/logout`, `/device`), SAML, `/register` and the test API answer no CORS.
- **Which origins:** a client's origins are the origins (`scheme://host[:port]`) of its `http` and `https` redirect URIs, plus its `allowed_origins`. Set them in the configuration, on the admin client form ("Allowed origins") or in [registration](#dynamic-client-registration). Changes apply to the next request.
- **Subdomain wildcards:** an `allowed_origins` entry may have one `*` in its leftmost host label, as Auth0 allows: `https://*.preview.example.com` or `https://pr-*.preview.example.com`. It stands for exactly one label of letters, digits and hyphens, so it allows `https://pr-12.preview.example.com` but not `https://a.b.preview.example.com`, `https://preview.example.com` or another scheme or port. At least two labels must follow the wildcard's label (`https://*.com` is refused), and IP addresses take no wildcard. Under the Auth0 profile such entries also cover the [web message](profiles.md#replacing-auth0) target.
- **Per client:** a preflight (`OPTIONS`) passes for an origin of any client, because the client is not known yet. The answer itself is readable only by an origin of the client the request is for: the authenticated client, or at userinfo the access token's client. When no client could be identified (a wrong secret, an invalid token), any client's origin can read the error, so your app sees why it failed.
- **The token endpoint refuses other origins:** a token request with an `Origin` the client does not allow, `null` included, gets 400 `invalid_request` naming the origin, the client and how to allow it, for every grant, before anything is used up: the code, refresh token or device code still works from the right origin. The refusal is readable when the origin belongs to some client; otherwise the browser reports a CORS error. Requests without `Origin` (from a server) are never affected.
- **Other endpoints** answer a disallowed origin as usual, without CORS headers, so the browser keeps the answer from the page. The server log has a line `cors origin not allowed` naming the origin, the path and the client.
- **Any origin, for quick tests:** `allow_any_origin` (configuration, the "Allow any origin" checkbox, or registration) lets every origin except `null` call that client. While any client has it, every preflight passes; other clients still check their own origins. `*` in `allowed_origins` is accepted only together with it.
- **Discovery and the key set** answer `Access-Control-Allow-Origin: *` to everyone.
- **Preflights** echo the requested headers (up to 20 valid names, so `Authorization`, `DPoP` and SDK headers such as `Auth0-Client` work) and the endpoint's methods, and are cached for `cors.max_age` (10 minutes by default). An origin no client allows, another method or a bad header name gets 403.
- **No credentials:** `Access-Control-Allow-Credentials` is never sent, so the browser sends no IdPify cookies with these calls; none of these endpoints needs them. Answers carry `Vary: Origin` and expose `WWW-Authenticate` and `DPoP-Nonce`.

## APIs and token exchange

A front end often calls API A, which calls API B as the same user. IdPify can issue the tokens for that chain.

**An API is a client with `api_scopes`.** Set them in the configuration or the admin UI. Other clients ask for them in `scope`:

- `api://<client_id>/<name>` or `<client_id>/<name>`, for one scope of that API;
- `api://<client_id>/.default` or `<client_id>/.default`, for all of its scopes.

The access token's `aud` is then the API, and its `scope` claim holds the API's scope names (`read write`, not the full strings). `client_id` stays the client that asked. The ID token is still for that client, and the response's `scope` is what was asked for. This works for every grant: the code flow, refresh, client credentials, the password grant, the device flow and `/test/token`. With the [Entra profile](profiles.md#replacing-entra-id), a user's token for an API also has `scp` (the same names) and `azp` (the client that asked).

**Resource indicators** (RFC 8707) name the API with a `resource` parameter instead, at `/authorize`, `/par` and the token endpoint's client credentials, password and token-exchange grants: `api://<client_id>`, or the API client's ID when that is an absolute URI (an API whose client ID is `https://api.example/`, say). Scope names the API exposes then stand for its scopes, so `resource=api://api-b&scope=openid read` is `openid api://api-b/read`, and with none the token gets all of the API's scopes. The response's `scope` shows the full API scopes. When a code is redeemed or a refresh token used, a `resource` must name the API the tokens are for; another one is `invalid_target` and, as with a wrong PKCE verifier, uses the code or refresh token up. A `resource` that is not an absolute URI, has a fragment, names no API, appears twice, or names another API than the scope's is `invalid_target`. The device flow and CIBA, on-behalf-of, and an emulated provider's own paths don't read `resource` (except that token exchange there refuses it, as before).

A request may combine the OIDC scopes (`openid`, `profile`, `email`, `groups`, `offline_access`) with scopes of one API. Scopes of two APIs, a name the API does not expose, or an API scope next to any other scope is `invalid_scope`: in the redirect for an authorization request, as a 400 from the token endpoint. A scope like `api://other/read`, where `other` exposes no API scopes, is an ordinary scope, as before. Any client may ask for any API's scopes.

**Token exchange.** A confidential client with `token_exchange` can swap a user's access token addressed to it for one addressed to an API. Discovery lists both grant types while at least one client may (a profile's discovery only those its provider has: see [Emulation profiles](profiles.md)). Two forms, both at `/token`; on-behalf-of also at the Entra tenant token endpoint, which refuses RFC 8693 as Entra does:

```sh
# RFC 8693 token exchange; audience=api-b or resource=api://api-b instead of scope asks for all of api-b's scopes
curl -u api-a:api-a-secret http://localhost:8080/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope=api://api-b/read
# → {"access_token": "...", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
#    "token_type": "Bearer", "expires_in": 3599, "scope": "api://api-b/read"}

# Entra on-behalf-of
curl -u api-a:api-a-secret http://localhost:8080/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d requested_token_use=on_behalf_of \
  -d assertion="$USER_TOKEN" \
  -d scope=api://api-b/.default
```

The new access token keeps the user's `sub`, `auth_time`, `amr` and `sid` (and `oid` and `tid` with the Entra profile). It has a new `jti` and the usual lifetime. There is no ID token, even when `openid` is asked for. The requesting client's `fault` applies, so API B can be tested against broken exchanged tokens.

The subject token is addressed to the requesting client when its `aud` is that client, or an array that holds it (as the Auth0 profile's tokens for an API and userinfo have).

**Actor tokens** (RFC 8693 delegation). With `actor_token` and `actor_token_type=urn:ietf:params:oauth:token-type:access_token`, the new token says who acts for the user. The actor token is an access token from this IdP addressed to the requesting client, for a user or an app: typically API A's own client credentials token. The new token gets `act` with the actor's `sub`, and the subject token's `act`, if it had one, nested inside, so a chain of APIs reads as `{"sub": "api-b", "act": {"sub": "api-a"}}`. Without an actor token the subject token's `act` is kept. Introspection returns `act`. An emulated provider's own token paths refuse actor tokens, as before.

**Refresh tokens.** On-behalf-of returns a `refresh_token` for API A when the scope includes `offline_access`, as Entra does; MSAL always sends it. RFC 8693 returns none, with or without `offline_access`, as Keycloak, Okta and Google STS do by default.

- **A refresh** (`grant_type=refresh_token` with API A's credentials, at `/token` or the tenant token endpoint) returns an access token for the same API (`aud` `api-b`, the same scopes) with the exchange's `sub`, `auth_time`, `amr` and `sid` (and `oid` and `tid`), `client_id` (and `azp` with the Entra profile) `api-a`, and API A's `fault` applied. It also returns a new refresh token while `offline_access` stays, and never an ID token.
- **Sign-out does not end it**, as Entra keeps confidential clients' refresh tokens at single sign-out.
- **It is refused** (`invalid_grant`) once API A no longer has `token_exchange` (IdPify's stand-in for removing the middle tier's permission in Entra), for another client, when the user is disabled or deleted, and after the user withdraws [consent](#consent) for API A. For a client that asks for consent, the user must have agreed to `offline_access` too; otherwise the exchange is `consent_required`.

With MSAL for Python and the Entra profile (https, as for the other flows), API A calls:

```python
app = msal.ConfidentialClientApplication("api-a", client_credential="api-a-secret",
    authority="https://idp.test/{tenant_id}", validate_authority=False)
result = app.acquire_token_on_behalf_of(user_assertion=user_token, scopes=["api://api-b/.default"])
```

This was checked with MSAL for Python 1.40: the token has `aud` `api-b`, `scp` with all of API B's scopes and `azp` `api-a`. MSAL adds `openid profile offline_access` to the scopes, so the answer has a refresh token, which MSAL keeps in its token cache, and no ID token. To refresh, API A takes the refresh token from the result (or the cache) and calls:

```python
result = app.acquire_token_by_refresh_token(refresh_token, scopes=["api://api-b/.default"])
```

This was checked with MSAL for Python 1.40 as well: the new token has `aud` `api-b` and `azp` `api-a`, and MSAL caches the new refresh token. MSAL records no account for an on-behalf-of answer (it has no ID token, as Entra's has none), so `acquire_token_silent` does not apply; a repeated `acquire_token_on_behalf_of` exchanges the user's token again.

Errors (all 400):

| Error | When |
|---|---|
| `unauthorized_client` | The client does not have `token_exchange`. |
| `invalid_request` | RFC 8693: no `subject_token`, a `subject_token_type` or `requested_token_type` other than the access token type, an `actor_token` without `actor_token_type` or the other way round, or an `actor_token_type` other than the access token type. On-behalf-of: `requested_token_use` is not `on_behalf_of`, or no `assertion`. |
| `invalid_target` | An `audience` or `resource` that is not an API, or not the API that `scope` names. |
| `invalid_grant` | The user's token is not an unexpired access token from this IdP addressed to the requesting client (an ID token, an app-only token, a token for another client, a tampered one), or the user is gone or disabled. The same for the actor token, which may also be an app's. |
| `invalid_grant` with `"suberror": "consent_required"` | The requesting client has `consent` and the user has not agreed to these scopes for it. The user agrees by signing in to that client once with the same scopes. |
| `invalid_scope` | `scope` names no API, or a scope the API does not expose. |

Access tokens are not revoked at logout, so an exchanged token stays valid until it expires, as in Entra. Not supported: custom App ID URIs, restricting which clients may ask for an API, the `may_act` claim, actor tokens other than access tokens, exchanging ID tokens, refresh tokens or tokens from other issuers, and token exchange through dynamic client registration.

## Dynamic client registration

Apps that register themselves when they start (RFC 7591) and manage their registration afterwards (RFC 7592) can do so with `"registration": {"enabled": true}`. Discovery then lists `registration_endpoint`.

```sh
# Register (add -H "Authorization: Bearer <initial_access_token>" when one is configured)
curl -s -H "Content-Type: application/json" http://localhost:8080/register -d '{
  "client_name": "Demo", "redirect_uris": ["http://localhost:3000/callback"],
  "grant_types": ["authorization_code", "refresh_token"]}'
# → 201 {"client_id": "...", "client_secret": "...", "registration_access_token": "...",
#        "registration_client_uri": "http://localhost:8080/register/<client_id>", ...}

# Read, replace and delete the registration with its registration access token
curl -s -H "Authorization: Bearer $RAT" http://localhost:8080/register/$CLIENT_ID
curl -s -X PUT -H "Authorization: Bearer $RAT" -H "Content-Type: application/json" http://localhost:8080/register/$CLIENT_ID \
  -d '{"client_name": "Demo", "redirect_uris": ["http://localhost:3000/new-callback"]}'
curl -s -X DELETE -H "Authorization: Bearer $RAT" http://localhost:8080/register/$CLIENT_ID
```

- **Metadata:** `redirect_uris` (required; absolute, no fragment), `client_name`, `post_logout_redirect_uris`, `backchannel_logout_uri` and `backchannel_logout_session_required` (see [Back-channel logout](#back-channel-logout)), `frontchannel_logout_uri` and `frontchannel_logout_session_required` (see [Front-channel logout](#front-channel-logout)), `token_endpoint_auth_method` (`client_secret_basic` by default, `client_secret_post`, or `none` for a public client, which must use PKCE), `grant_types` (`authorization_code` by default, `implicit`, `refresh_token`, `client_credentials` but not for a public client) and `response_types` (`["code"]` by default; see [Implicit and hybrid flows](#implicit-and-hybrid-flows)). Other fields, such as `logo_uri`, are ignored and not echoed. Errors are 400 `invalid_redirect_uri` or `invalid_client_metadata`.
- **Afterwards:** a registered client is an ordinary client. It gets the default second-factor policy and can be edited, rotated and deleted in the admin UI, where it is marked "Registered". A `PUT` replaces the metadata and keeps the `client_id` and secret. Configured clients and clients made in the admin UI can't be read or changed through `/register`: the answer is 401, as for a wrong token.
- **Housekeeping:** registered clients stay until deleted, also across restarts with a `data_dir`. `/test/reset` removes them.
- **Browser apps:** `allowed_origins` and `allow_any_origin`, checked like the [configuration settings](#browser-apps-cors) (400 `invalid_client_metadata` for a value that is not an origin, or `*` without `allow_any_origin`). Reads return them.
- **CIBA:** `backchannel_token_delivery_mode` (`poll` or `ping`; `push` is refused), `backchannel_client_notification_endpoint` (required for `ping`), `backchannel_user_code_parameter` and `backchannel_authentication_request_signing_alg` (which needs `jwks` or `jwks_uri`). With CIBA on, `grant_types` may list `urn:openid:params:grant-type:ciba` (not for a public client). `backchannel_authentication_request_signing_alg` is refused: signed CIBA requests are not supported. Reads return them. See [CIBA](#ciba).
- **Keys:** `jwks` (inline public keys, checked like the `jwks` setting) or `jwks_uri` ([fetched](#keys-from-a-url); not both), `token_endpoint_auth_method` `private_key_jwt` (needs one of them; no secret is issued) or `client_secret_jwt` (a secret is issued, for [HS256 assertions](#secret-signed-assertions)), `request_uris` ([request objects by reference](#request-objects-by-reference)), `require_signed_request_object`, `require_pushed_authorization_requests` and `dpop_bound_access_tokens` (see [DPoP](#dpop); `dpop_nonce` is not registration metadata and is ignored). Reads return them.
- **Userinfo and ID token encryption:** `userinfo_signed_response_alg`, `id_token_encrypted_response_alg` and `id_token_encrypted_response_enc` (see [Encrypted ID tokens and signed userinfo](#encrypted-id-tokens-and-signed-userinfo)), checked like the configuration settings; reads return them when set, the content encryption with its default.
- **Authorization response algorithm:** `authorization_signed_response_alg` for [JARM](#signed-authorization-responses-jarm), any enabled algorithm allowed for the profile but HS256; reads return it (RS256 when not given).
- **ID token algorithm:** `id_token_signed_response_alg`, any enabled algorithm allowed for the profile (see [Signing algorithms](signing-keys.md#signing-algorithms)); reads return it. `HS256` needs a client with a secret (not `none` or `private_key_jwt`), and the issued secret is long enough for it.
- **Software statements:** see [below](#software-statements).
- **Not supported:** per-client restrictions: `grant_types` is checked and echoed, but a client can use every grant, like any other client.
- **Open registration** lets anyone who can reach IdPify create clients. The server logs a warning at start. Outside a private test network, set `registration.initial_access_token`.
- **Local addresses:** a registered client's URLs that IdPify calls (`backchannel_logout_uri`, `backchannel_client_notification_endpoint`, `jwks_uri`, `request_uris`) may not point to a loopback, private, link-local or multicast address, `localhost` or a name below it (`invalid_client_metadata`). A host name is checked again against the address it resolves to when IdPify connects, and those calls go direct, not through `HTTPS_PROXY`. Set `registration.allow_local_urls` when the registering apps run on the same host or network, as in a local test setup. Clients from the configuration file or the admin page are not restricted.

### Software statements

A software statement (RFC 7591 section 2.3) is a JWT from a party the server trusts, a software publisher or a directory, holding client metadata. Name the issuers registration trusts, with their public keys:

```json
"registration": {
  "enabled": true,
  "software_statements": {
    "issuers": [{"issuer": "https://directory.example", "jwks": {"keys": [{"kty": "RSA", "kid": "dir-1", "n": "...", "e": "AQAB"}]}}],
    "required": false
  }
}
```

- **Verifying:** the statement's `iss` chooses the issuer; it must be signed with one of that issuer's keys, under the same algorithm and header rules as [client assertions](#key-based-clients), and its `exp` and `nbf`, when present, must be valid. `aud` and `jti` are not checked.
- **Metadata:** every claim but the JWT ones (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`) replaces the request's member of the same name, as RFC 7591 asks, and is then checked like any other metadata. The response, and later reads, return `software_statement` unchanged, with `software_id` and `software_version` when given. An update (`PUT`) is checked the same way and replaces them.
- **Refusals:** a statement that is not a JWT, is signed with another key, has no `iss`, has expired or is not valid yet is `invalid_software_statement`; one whose issuer is not listed, or any statement when none is listed, is `unapproved_software_statement`. With `required`, a registration or update without a statement is `invalid_software_statement`.

## Device flow

Command-line tools, TVs and other devices without a browser sign users in with the OAuth 2.0 Device Authorization Grant (RFC 8628). Turn it on with `"device_flow": {"enabled": true}`; every client may then use it. Discovery lists `device_authorization_endpoint` and the grant type `urn:ietf:params:oauth:grant-type:device_code`.

1. The device asks for a code, with its client ID (and secret, for a confidential client) and scopes:

   ```sh
   curl -s -d client_id=cli -d scope="openid profile offline_access" http://localhost:8080/device_authorization
   ```

   The answer has `device_code`, `user_code` (such as `WDJB-MJHT`), `verification_uri` (`{issuer}/device`), `verification_uri_complete` (the same with the code filled in), `expires_in`, `interval` and a `message` to show the user. Add `acr_values=mfa` to require a second factor.
2. The user opens `/device` in a browser and types the code (letter case, spaces and the dash don't matter), signs in, and chooses **Allow** or **Deny** on a page that names the app and the code. The usual sign-in rules apply: the client's and the user's MFA policy, enrollment and step-up. When the client asks for [consent](#consent), the same page lists the scopes with the same choice per scope, Allow stores the answer, and the device's tokens carry only the granted scope; Allow with nothing granted denies the code.
3. Meanwhile the device polls the token endpoint:

   ```sh
   curl -s -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=cli \
     -d device_code=<device_code> http://localhost:8080/token
   ```

   After Allow, it gets the usual token response, with ID and access tokens, a refresh token when `offline_access` was granted, and the client's `fault` applied. A device code works once, and only for the client that asked for it (`invalid_grant` otherwise).

Every answer a device must handle can be reached on purpose:

| Error (400) | How to get it |
|---|---|
| `authorization_pending` | Poll before the user has answered. |
| `slow_down` | Poll again sooner than `interval` seconds after the previous poll. Each time adds 5 seconds to that code's interval. |
| `access_denied` | Choose Deny, or cancel the sign-in. |
| `expired_token` | Poll after `code_lifetime`. Set `"device_flow": {"interval": "1s", "code_lifetime": "3s"}` to get there quickly. |

### The device flow at a provider's paths

Under an [emulation profile](profiles.md), the device flow at the provider's own paths answers as that provider does, so an app written for it reads the fields and errors it expects. IdPify's own `/device_authorization` (and `/token` where no profile presents it as its provider's) keeps the answers above.

| Profile | Device code path | Answer members | Polling refusals |
|---|---|---|---|
| Entra | `/{tenant}/oauth2/v2.0/devicecode` | `verification_uri` and `message`, no `verification_uri_complete` | 400 in Entra's error body: `authorization_pending` (AADSTS70016, also when polling too fast: Entra has no `slow_down`), `authorization_declined` (AADSTS65004), `expired_token` (AADSTS70019), `bad_verification_code` (AADSTS70018) for an unknown code |
| Okta | `/oauth2/{server}/v1/device/authorize` | `verification_uri` and `verification_uri_complete`, no `message` | RFC 8628's, with Okta's `authorization_pending` description |
| Auth0 | `/oauth/device/code` | `verification_uri` and `verification_uri_complete`, no `message` | 403 `authorization_pending`, 429 `slow_down`, 403 `access_denied`, 403 `expired_token` (once; then 400 `invalid_grant`) |
| Google | `/device/code` | `verification_url` (Google's name), nothing else | 428 `authorization_pending`, 403 `slow_down`, 403 `access_denied`; only `openid`, `email` and `profile` are allowed (`invalid_scope`), and every device grant gets a refresh token |

Cognito and Firebase have no device flow, as their providers have none. Code lifetimes and intervals come from `device_flow` under every profile; the verification URI is always IdPify's `{issuer}/device`.

With MSAL for Python and the [Entra profile](profiles.md#replacing-entra-id), use the tenant authority as for the other flows (`https`, `validate_authority=False`); MSAL finds `/{tenant_id}/oauth2/v2.0/devicecode` in the tenant discovery. Port 443 is not needed:

```python
app = msal.PublicClientApplication("cli", authority="https://idp.test/{tenant_id}", validate_authority=False)
flow = app.initiate_device_flow(scopes=[])
print(flow["message"])
result = app.acquire_token_by_device_flow(flow)  # polls until the user answers
```

Device codes live in memory: a restart or `/test/reset` drops them. Anyone who can reach IdPify can request a code and anyone with a user code can answer it, so keep the switch for test environments.

## CIBA

Call-centre agents, point-of-sale terminals and banking back offices sign users in with OpenID Connect Client-Initiated Backchannel Authentication (CIBA): the app names the user, the user approves somewhere else, and the app gets tokens by polling, or after a ping. Turn it on with `"ciba": {"enabled": true}`; every confidential client may then use it, in `poll` mode unless its `backchannel_token_delivery_mode` is `ping`. Discovery lists `backchannel_authentication_endpoint` (`{issuer}/bc-authorize`), `backchannel_token_delivery_modes_supported` (`["poll","ping"]`), `backchannel_user_code_parameter_supported` (`false`) and the grant type `urn:openid:params:grant-type:ciba`.

The user's own account is the authentication device: signed-in users get **Sign-in requests** in the sidebar, which lists the requests that name them, with the app, the binding message and the time left. **Review** opens one; it asks for a second factor first when the client or the user requires MFA or the request sent `acr_values=mfa`, and, when the client asks for [consent](#consent), lists the scopes with the same choice per scope as the consent page. **Allow** and **Deny** answer it. Nothing tells a user who isn't signed in: the request waits until it is answered or expires. In CI, answer through the [test API](test-api.md) instead.

**Poll mode, end to end:**

```sh
# 1. The app names the user (a username or an email address) and gets an auth_req_id.
curl -s -u bank:bank-secret -d scope="openid profile offline_access" -d login_hint=alice \
  -d binding_message="Order 4711" http://localhost:8080/bc-authorize
# → {"auth_req_id": "...", "expires_in": 300, "interval": 5}

# 2. alice opens http://localhost:8080/account/sign-in-requests, reviews "Order 4711" and chooses Allow.
#    (Or a test does it: see the test API.)

# 3. The app polls, no faster than interval, until it gets the tokens.
curl -s -u bank:bank-secret -d grant_type=urn:openid:params:grant-type:ciba \
  -d auth_req_id=$AUTH_REQ_ID http://localhost:8080/token
# → 400 {"error": "authorization_pending"} ... then 200 {"id_token": ..., "access_token": ..., "refresh_token": ...}
```

**Ping mode:** give the client `"backchannel_token_delivery_mode": "ping"` and `"backchannel_client_notification_endpoint": "http://localhost:3000/ciba"`, and send `client_notification_token` with each request. When the user answers (Allow or Deny), IdPify POSTs `{"auth_req_id": "..."}` as JSON to the endpoint with `Authorization: Bearer <client_notification_token>`, once, through the [back-channel logout](#back-channel-logout) client: no redirects followed, the same 5-second timeout, not retried. The answer page (or the test API's 204) comes after the ping has been tried, so a slow endpoint slows it down. A failed ping is logged and changes nothing; the app can still poll. Expired requests are not notified.

```sh
curl -s -u pingbank:pingbank-secret -d scope=openid -d login_hint=alice \
  -d client_notification_token=t0k3n http://localhost:8080/bc-authorize
# alice allows it → POST http://localhost:3000/ciba, Authorization: Bearer t0k3n, {"auth_req_id": "..."}
curl -s -u pingbank:pingbank-secret -d grant_type=urn:openid:params:grant-type:ciba \
  -d auth_req_id=$AUTH_REQ_ID http://localhost:8080/token
```

**The request.** `POST /bc-authorize` authenticates the client as the token endpoint does (secrets or [`private_key_jwt`](#key-based-clients), whose assertion may name the issuer or the endpoint's URL as `aud`). It takes `scope` (must contain `openid`), exactly one of `login_hint` (a username, or an email address in any letter case; with two users on one address the first by username wins, so keep addresses unique) or `id_token_hint` (an ID token IdPify issued to this client, also once expired), and optionally `binding_message` (at most 100 characters, no line breaks), `requested_expiry` (1 to 3600 seconds, instead of `request_lifetime`), `acr_values=mfa` and, for ping clients, `client_notification_token` (required, at most 1024 characters). The answer has `auth_req_id`, `expires_in` and `interval`.

**The token.** After Allow the poll gets ID and access tokens, and a refresh token when `offline_access` was granted, once, built like every other token response: the client's `fault` applies, a [DPoP](#dpop) proof binds the access token, and the ID token has no `nonce`. Tokens from an approval on the account page carry that browser session's `sid`, `auth_time` and `amr`, and the client counts as used in the session, so signing out sends it a [logout token](#back-channel-logout). Approvals through the test API have no session.

Every answer a CIBA client must handle can be reached on purpose:

| Error | Where | How to get it |
|---|---|---|
| `invalid_client` (401) | `/bc-authorize` | No secret, a wrong secret or an unknown client. |
| `unauthorized_client` | `/bc-authorize` | A public client. |
| `invalid_scope` | `/bc-authorize` | A `scope` without `openid`. |
| `invalid_request` | `/bc-authorize` | Neither or both hints, `login_hint_token`, a `user_code` from a client without user codes, a `requested_expiry` outside 1–3600, a ping client without `client_notification_token`, an unsigned request from a client that signs, or a signed request that fails a check. |
| `missing_user_code` | `/bc-authorize` | No `user_code` from a client with `backchannel_user_code_parameter`. |
| `invalid_user_code` | `/bc-authorize` | A wrong `user_code`, or one for a user without a code. |
| `invalid_binding_message` | `/bc-authorize` | A `binding_message` over 100 characters or with a line break. |
| `unknown_user_id` | `/bc-authorize` | A hint that names no user or a disabled one, or an ID token that is forged, from another issuer or for another client. This answer tells whether a username exists, which is fine for a test IdP. |
| `authorization_pending` | `/token` | Poll before the user has answered. |
| `slow_down` | `/token` | Poll again sooner than `interval` seconds after the previous poll. Each time adds 5 seconds to that request's interval. |
| `access_denied` | `/token` | Choose Deny, or cancel the second-factor step. |
| `expired_token` | `/token` | Poll after the request expired. Send `requested_expiry=2`, or set `"ciba": {"interval": "1s", "request_lifetime": "3s"}`. |
| `invalid_grant` | `/token` | An unknown or already redeemed `auth_req_id`, or another client's. |

All errors but `invalid_client` are 400.

**Faults** for ping clients: `ciba_ping_wrong_token` sends the ping with another bearer token, and `ciba_ping_missing` sends none, so you can test that the app checks the token and falls back to polling. Neither changes the tokens, and the token faults don't change the ping.

**User codes:** give a user a `ciba_user_code` (in the configuration, on the admin user page or with the test API's `PATCH /test/users/{username}`) and the client `"backchannel_user_code_parameter": true`. The client must then send the user's code as `user_code`, so an app cannot start sign-ins for a user who has not told it their code.

**Signed requests:** a client can send its parameters as `request`, a JWT signed with one of its keys (`jwks` or `jwks_uri`) with `aud` the issuer, `iss` its client ID, `exp`, `iat`, `nbf` and `jti`; the claims are the parameters and other form parameters are ignored, but the client still authenticates. With `backchannel_authentication_request_signing_alg` set, the client must sign, with that algorithm. Discovery lists the algorithms in `backchannel_authentication_request_signing_alg_values_supported`.

**Not supported:** push mode (refused in the configuration, the admin form and registration), `login_hint_token`, and an Entra tenant alias (Entra ID has no CIBA). CIBA requests live in memory: a restart or `/test/reset` drops them. Any confidential client can start a request for any user, so keep the switch for test environments.

## Sign-out

`/logout` (the `end_session_endpoint`, GET or POST) ends the browser's session, tells the session's apps (back-channel, front-channel, SAML), and shows the "Signed out" page or goes to a registered `post_logout_redirect_uri` with `state` (the client is `client_id`, or else the audience of `id_token_hint`).

- **Sign-out at once** when the request carries an `id_token_hint` that is a valid ID token of the browser's session (its `sid`), or is a POST with the session's CSRF token (the **Sign out** button in IdPify's pages). An app that signs users out should send the ID token it got.
- **Otherwise IdPify asks** on a "Sign out?" page, as OpenID Connect RP-Initiated Logout recommends, so another site cannot sign a user out by sending the browser to `/logout`. **Sign out** posts the request on with the token; **Stay signed in** keeps the session. A browser without a session gets the "Signed out" page at once.
- **Emulation profiles' sign-out paths** (Entra's tenant path, Okta's, Auth0's, AD FS's, B2C's, Cognito's `/logout` with its own parameters) keep their provider's rules; Keycloak's realm path asks as Keycloak does.
- A test script that signs out with a bare `GET /logout` gets the page: send `id_token_hint`, or post the page's form.
- **An unregistered `post_logout_redirect_uri`** still signs the user out and tells every app of the session, SAML service providers included (over SOAP, or through the browser); the last page then says why the browser was not sent back.

## Back-channel logout

Apps that keep their own session can be told when the user's session at IdPify ends (OpenID Connect Back-Channel Logout 1.0). Give the client a `backchannel_logout_uri`, in the configuration, the admin UI or through registration. Discovery says `backchannel_logout_supported` and `backchannel_logout_session_supported`.

- **When:** a session ends through `/logout` (also the Entra tenant path and the Okta logout path), a SAML LogoutRequest, an administrator revoking the session, an administrator or the test API disabling or deleting the user, or a revocation of all of the user's sessions (the admin page's **Revoke all sessions**, the account page's **Sign out everywhere**, the test API). Each client that got a code in that session and has a URI gets one POST, `application/x-www-form-urlencoded` with `logout_token=...`.
- **When not:** a session that expires, one that another user's sign-in replaces (under the Entra and Google profiles it stays signed in instead, see [Account picker](profiles.md#account-picker-entra-and-google)), and `/test/reset` send nothing. Clients not used in the session are not called. When the same user signs in again in the browser (a step-up to MFA, `prompt=login`), the session goes on: it keeps its `sid`, its SAML `SessionIndex` and the apps it signed in to, so a later logout still reaches them, while its cookie and CSRF token are new.
- **The token:** a JWT signed like ID tokens, with `typ: logout+jwt`, `iss`, `aud` (the client), `iat`, `exp` (two minutes), `jti`, `sub`, `sid` (as in the session's ID tokens) and `events` with `http://schemas.openid.net/event/backchannel-logout`. No `nonce`.
- **Delivery:** before the request that ended the session is answered, so your test can check the app right away. All clients at once, 5 seconds each, no redirects followed, no retries. A 2xx answer counts as signed out, anything else as not confirmed.
- **Reporting:** the "Signed out" page lists each app as signed out or not confirmed. A SAML provider that started the logout gets `PartialLogout` if an app did not confirm. A revocation in the admin UI says so, and the test API's revocation lists the apps under `backchannel`. Each failure is logged with the client, URI and status.
- **Faults:** `logout_expired`, `logout_wrong_audience`, `logout_wrong_issuer`, `logout_bad_signature` and `logout_nonce` break only the logout token, so the app can sign in normally and then be sent a bad one. The other faults leave logout tokens alone.
- **Outbound requests:** IdPify POSTs to whatever URI a client from the configuration file or the admin page has. For a client that [registered itself](#dynamic-client-registration) it does not call loopback, private or link-local addresses unless `registration.allow_local_urls` is set (see there). The body is fixed, the answer is discarded and only its status is logged. The system trust store is used for https, so a self-signed endpoint fails; use `http` in a test network.

## Front-channel logout

Apps can also learn about a logout through the user's browser (OpenID Connect Front-Channel Logout 1.0): the page the logout ends on loads each app's logout URL in a hidden frame. Give the client a `frontchannel_logout_uri`, in the configuration, the admin UI or through registration, and turn on `frontchannel_logout_session_required` to get `iss` and `sid`. Discovery says `frontchannel_logout_supported` and `frontchannel_logout_session_supported`.

- **When:** a browser logs out at `/logout` or at an [emulation profile's](profiles.md) logout path (Entra's tenant path, Okta's `/v1/logout`, Auth0's `/v2/logout` and `/oidc/logout`; Cognito's `/logout` is the root one), or a SAML LogoutRequest ends its session. Each client that got a code in that session and has a URI gets one frame. Sessions ended without the user's browser (an administrator revoking it, disabling or deleting the user, expiry, `/test/reset`, a SOAP LogoutRequest) load nothing: there is no page to put frames on. Use [back-channel logout](#back-channel-logout) for those.
- **The URL:** the URI as registered. With the session setting, `iss` (the OIDC issuer, the tenant issuer with the Entra profile) and `sid` (as in the session's ID tokens) are added to its query, next to its own parameters.
- **The frames:** hidden, and sandboxed with `allow-scripts allow-same-origin`: the app's page runs its script and reads its own cookies, but can't navigate the signed-out page, open popups or submit forms.
- **Where:** when the logout ends on IdPify's "Signed out" page (or the error page for an unregistered `post_logout_redirect_uri`), the frames are on that page. When it ends with a redirect to a `post_logout_redirect_uri` or with an answer to a SAML provider, the browser first gets a "Signing you out" page with the frames; it goes on when every frame has loaded, or after 5 seconds, to the same redirect or answer as without frames. Without JavaScript, the "Continue" button does it (`GET /logout/continue`, which works once, for 10 minutes). A logout without front-channel clients has no extra page.
- **Content security policy:** only a page with frames gets `frame-src` with exactly the frames' origins; every other directive, and every other page, keep the usual policy. That is why the URI's host must be a plain name or IP address: anything else (`;`, `,`, quotes, spaces, `*`) could change the policy.
- **Reporting:** the page lists front-channel apps as "Notified", next to the back-channel and SAML results. IdPify can't know whether a frame worked, so they never make a SAML answer `PartialLogout`.
- **With back-channel logout:** a client with both URIs gets both: the logout token before the page is answered, and the frame on the page.
- **Faults:** `frontchannel_wrong_iss` puts `{issuer}/wrong-issuer` in `iss`, and `frontchannel_wrong_sid` a `sid` of no session, also with the session setting off, so the app can be tested for checking them. Tokens are unaffected.
- **Third-party cookies:** many browsers don't send cookies to a frame from another site, so the app may not see its own session cookie in the frame. End the session by `sid` on the server instead, which is what the session setting is for.
- **Open registration:** anyone who can register a client can make the browsers of users who signed in to it load a URL of its choice when they log out. That is the protocol; the frames are sandboxed and only that client's origin is allowed. Set `registration.initial_access_token` outside a private network.
