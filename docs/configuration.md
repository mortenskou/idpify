# Configuration

Every configuration key, environment variables in the file, the configuration in an environment variable, and sessions that survive a restart.

- [Users](#users)
- [Clients](#clients)
- [Service providers](#service-providers)
- [Environment variables](#environment-variables)
- [Configuration in an environment variable](#configuration-in-an-environment-variable)
- [Sessions across restarts](#sessions-across-restarts)

Everything is in one JSON file (or in [one environment variable](#configuration-in-an-environment-variable)). Start from [`config.example.json`](../config.example.json). The top-level keys come first, then the keys of [users](#users), [clients](#clients) and [service providers](#service-providers). Mistakes that would otherwise be silently ignored stop the server at startup with a message: an unknown key, anything after the configuration object, the same user, client or service provider listed twice, or a value that a choice field (`mfa`, `fault`, `nameid_format`, `slo_binding`, `encryption_method`, `key_transport`) does not accept. String values can take [environment variables](#environment-variables).

| Key | Purpose |
|---|---|
| `issuer` | Public base URL (default `http://localhost:8080`). It is the OIDC issuer and the SAML entity ID. Cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` when it is https; under the [Auth0 profile](profiles.md#replacing-auth0) with an https issuer the session cookie is `SameSite=None`. |
| `listen` | Listen address (default `:8080`). |
| `data_dir` | Where `store.json` and the keys are kept (default `./data`). |
| `in_memory` | Keep everything in memory. The signing key is regenerated on every start unless `signing` is set. |
| `signing.key`, `signing.certificate` | PEM files with the RSA signing key (PKCS#8 or PKCS#1, at least 2048 bits) and its certificate. Set both or neither. When set, they sign tokens and SAML messages and are published in the JWKS and the SAML metadata, also with `in_memory`, so apps can pin the certificate. Nothing is written to `data_dir` for them. Paths are relative to the working directory. |
| `signing.algorithms` | Signing algorithms besides RS256, which is always on: `PS256`, `ES256`, `RS384`, `RS512`, `ES384`, `EdDSA` and `HS256`, e.g. `["RS256","ES256","PS256"]`. Each gets its own key except HS256, which has none, as it is keyed with each client's secret (see [HS256 ID tokens](signing-keys.md#hs256-id-tokens)). Default: RS256 only. See [Signing algorithms](signing-keys.md#signing-algorithms). |
| `signing.previous_keys` | How many replaced keys each algorithm keeps published after rotations, 1 to 5. Default 1. See [Several previous keys](signing-keys.md#several-previous-keys). |
| `signing.rotation` | Rotate the keys on a schedule: `{"every": "24h", "keep_previous": "2h"}`. `every` is at least `1m`; `keep_previous` (how long each previous key stays published after the rotation that replaced it) is at most `every` × `signing.previous_keys`, by default the longer of the access and ID token lifetimes. Off by default. See [Scheduled rotation](signing-keys.md#scheduled-rotation). |
| `signing.keys` | PEM files with the keys of enabled algorithms, instead of generated ones: `{"ES256": "ec.pem", "PS256": "pss.pem"}`. ES256 takes a P-256 key and ES384 a P-384 key (PKCS#8 or SEC 1), PS256, RS384 and RS512 an RSA key of at least 2048 bits (PKCS#8 or PKCS#1), EdDSA an Ed25519 key (PKCS#8). The RS256 key is `signing.key`. Nothing is written to `data_dir` for them. |
| `emulate.profile` | The hosted identity provider to [emulate](profiles.md): `none` (default, also when empty), `entra`, `cognito`, `okta`, `auth0`, `google`, `firebase`, `keycloak`, `apple`, `b2c`, `adfs` or `github`. |
| `emulate.entra.tenant_id` | A GUID, required with `emulate.profile` `entra`: see [Replacing Entra ID](profiles.md#replacing-entra-id). Checked even when another profile is chosen. |
| `emulate.entra.external_id` | `true`: the tenant is an Entra External ID (external) tenant, without the `common` and `organizations` paths, user realm discovery and the password grant at the tenant token path. See [Entra External ID tenants](profiles.md#entra-external-id-tenants). |
| `emulate.cognito.user_pool_id` | A user pool ID such as `us-east-1_Example1` (a region, `_`, letters and digits), required with `emulate.profile` `cognito`: see [Replacing Amazon Cognito](profiles.md#replacing-amazon-cognito). Checked even when another profile is chosen. |
| `emulate.okta.authorization_server` | `default` (also when empty), a custom authorization server ID of up to 64 letters and digits such as `aus1a2b3c4d5e6f7g8h9`, or `org` for the org authorization server: see [Replacing Okta](profiles.md#replacing-okta). Checked even when another profile is chosen. |
| `emulate.okta.audience` | The access-token audience of the custom authorization server (default `api://default`). Not allowed with `org`. |
| `emulate.okta.groups_filter` | A regular expression a group name must match in full to be in the `groups` claim (default `.*`), like Okta's "Matches regex" filter. |
| `emulate.auth0.provider` | The `sub` prefix, Auth0's identity provider ID (default `auth0`; `google-oauth2`, `samlp`, …): lower-case letters, digits and `-`. See [Replacing Auth0](profiles.md#replacing-auth0). The `emulate.auth0` settings are checked even when another profile is chosen. |
| `emulate.auth0.default_audience` | The tenant's default API: the client ID of a client in the file with `api_scopes`, used when a request names no `audience`. |
| `emulate.auth0.allowed_logout_urls` | The tenant's allowed logout URLs (absolute http or https, no fragment), for `/v2/logout` without `client_id` and `/oidc/logout` without a client. |
| `emulate.auth0.groups_claim` | A namespaced claim name (an http or https URL, not on `auth0.com`, `webtask.io` or `webtask.run`) that carries the user's groups in ID tokens, JWT access tokens and userinfo. |
| `emulate.auth0.rbac` | Per API (its client ID in the file): `{"add_permissions": true, "roles": {"<group>": ["<api scope>", …]}}`. The user's groups act as Auth0 roles. |
| `emulate.google.issuer` | `provider` (default, also when empty): tokens and discovery carry `https://accounts.google.com`, which Google's libraries require; `local`: the configured `issuer`, for generic OIDC libraries that want discovery's `issuer` to be its URL. See [Replacing Google Sign-In](profiles.md#replacing-google-sign-in). The `emulate.google` and `emulate.firebase` settings are checked even when another profile is chosen. |
| `emulate.google.hosted_domains` | Email domains whose users get an `hd` claim, as Google Workspace accounts do: `["example.com"]`. Stored in lower case; no `@`, `*`, `/` or spaces, and no domain twice. |
| `emulate.firebase.project_id` | The Firebase project ID, required with `emulate.profile` `firebase`: 6 to 30 lower-case letters, digits and `-`, starting with a letter, not ending with `-`, and not one of IdPify's own paths (`static`, `account`, `authorize`, …). See [Replacing Firebase Authentication](profiles.md#replacing-firebase-authentication). |
| `emulate.firebase.issuer` | `provider` (default): `https://securetoken.google.com/{project_id}`, what every Firebase verifier compares; `local`: `{issuer}/{project_id}`. |
| `emulate.firebase.toolkit_client` | The `client_id` of a client in the file whose tokens, MFA policy, allowed origins and fault the [Identity Toolkit paths](profiles.md#signing-in-with-the-firebase-client-sdks) use; it must not ask for consent. Empty (the default) leaves those paths off. |
| `emulate.firebase.sign_up` | Let the Identity Toolkit's `accounts:signUp` [create accounts](profiles.md#signing-in-with-the-firebase-client-sdks). Off by default. |
| `emulate.firebase.email_enumeration_protection` | On (the default, as in new Firebase projects), every failed toolkit sign-in is `INVALID_LOGIN_CREDENTIALS`; `false` gives the older `EMAIL_NOT_FOUND` and `INVALID_PASSWORD`. |
| `emulate.firebase.api_key` | When set (letters, digits, `-` and `_`), Identity Toolkit requests must carry it as `?key=`; empty (the default) accepts any key, as Firebase's emulator does. |
| `emulate.keycloak.realm` | The realm name (default `master`): 1 to 64 letters, digits, `.`, `_` and `-`, not `.` or `..`. See [Replacing Keycloak](profiles.md#replacing-keycloak). The `emulate.keycloak` settings are checked even when another profile is chosen. |
| `emulate.keycloak.client_roles` | Client roles from groups: `{"<client ID>": {"<group>": ["<role>", …]}}`. Members of the group get the roles in `resource_access`, and the client is in their access tokens' `aud`. Names have no spaces or control characters. |
| `emulate.apple.team_id` | The Apple developer team ID, required with `emulate.profile` `apple`: ten upper-case letters or digits. It is the `iss` of the apps' client secrets, and `sub` and relay addresses derive from it. See [Replacing Sign in with Apple](profiles.md#replacing-sign-in-with-apple). The `emulate.apple` settings are checked even when another profile is chosen. |
| `emulate.apple.issuer` | `provider` (default, also when empty): tokens and discovery carry `https://appleid.apple.com`; `local`: the configured `issuer`, for generic OIDC libraries. |
| `emulate.apple.real_user_status` | `0`, `1` or `2`: the `real_user_status` of the first authorization's ID token (unsupported, unknown, likely real). Left out (the default), ID tokens have none, as Apple's for the web. |
| `emulate.b2c.tenant` | The B2C tenant name, required with `emulate.profile` `b2c`: 3 to 26 lower-case letters and digits, the `contosob2c` of `contosob2c.onmicrosoft.com` in paths and API scopes. See [Replacing Azure AD B2C](profiles.md#replacing-azure-ad-b2c). The `emulate.b2c` settings are checked even when another profile is chosen. |
| `emulate.b2c.tenant_id` | The tenant's ID, a GUID, required with the profile: the issuer is `{issuer}/{tenant_id}/v2.0/`, and paths may name it instead of the tenant name. |
| `emulate.b2c.policies` | The user flows (`B2C_1_…`) and custom policies (`B2C_1A_…`) served, each with its own paths; names are unique ignoring case. Default `["B2C_1_signupsignin1"]`. |
| `emulate.b2c.policy_claim` | The claim that names the policy: `tfp` (default) or `acr` (B2C's setting for older policies). |
| `emulate.adfs.domain` | The UPN suffix of the [AD FS profile](profiles.md#replacing-ad-fs): `upn` is `{username}@{domain}`. A DNS name; default the issuer's host name. |
| `emulate.github.expiring_tokens` | `true` (default): the [GitHub profile](profiles.md#replacing-github)'s tokens last 8 hours with a refresh token; `false`: tokens without refresh tokens, lasting a year. Under the profile `tokens.access_token_ttl` defaults to 8h and `tokens.refresh_token_ttl` to 184 days. |
| `emulate.auth0.organizations`, `emulate.auth0.organization_names` | Organizations: `[{"id": "org_…", "name": "acme", "members": ["alice"]}]` (IDs `org_` and letters or digits, names lower case, both unique, members are usernames); with `organization_names` the `organization` parameter also takes a name and tokens carry `org_name`. |
| `entra.tenant_id` | Deprecated: the earlier form of `emulate.profile` `entra` with `emulate.entra.tenant_id`. It still works and logs a warning at start; it can't be combined with the `emulate` block. It will be removed in the next major version. |
| `saml.publish_encryption_key` | Add the IdP certificate to the SAML metadata as an encryption key, so service providers can [encrypt NameIDs](saml.md#encrypted-nameids-and-attributes) in their logout requests to it. Off by default. |
| `seed_mode` | `create` (default): `users`, `clients` and `service_providers` are created only when missing, so edits made in the UI survive restarts. `overwrite`: on every start they are set to exactly what this file says (a key left out gets its default); a user keeps its ID and passkeys. Entries that are not in the file are left alone. `overwrite` resets passwords, TOTP secrets and client secrets on every start, so use it for test environments. |
| `trust_proxy` | Set to `true` when the server runs behind a reverse proxy. The address shown for a session is then the last entry of `X-Forwarded-For`, which is the one the nearest proxy added. Off by default, where the header is ignored and the address of the connection is shown. With more than one proxy in a row, the inner proxy's address is shown. |
| `admin` | The bootstrap admin: `username` and `password` (both required; `password_hash`, a stored hash as an [export with credentials](#exporting-the-configuration) writes it, may replace `password`), `email`, `name`, `mfa` (`"required"` forces a second factor), and `id` (a fixed user ID, see `users[]`). It is re-applied on every start, its password always comes from this file, and it can't be deleted from the UI. |
| `webauthn.rp_id`, `rp_name`, `origins` | Passkey settings. They default to the issuer's host, `IdPify`, and the issuer's origin. |
| `tokens.access_token_ttl`, `id_token_ttl`, `refresh_token_ttl`, `session_ttl` | Go durations such as `"1h"` or `"15m"`, greater than zero. Leave one out to get its default: 1h, 1h, 24h, 8h (`refresh_token_ttl` is 90 days under the [Entra profile](profiles.md#replacing-entra-id)). |
| `tls.cert`, `tls.key` | Certificate and key files to serve https. |
| `tls.self_signed` | Generate a self-signed certificate for the issuer's host instead. |
| `tls.client_certificates` | Ask every connection for a TLS client certificate, for [mutual TLS](oidc.md#mutual-tls) client authentication and certificate-bound tokens. Never required: clients without one work as before. Needs `tls.cert` or `tls.self_signed`. Off by default. |
| `tls.client_ca` | A PEM file of the CA certificates that issue `tls_client_auth` clients' certificates. Needs `tls.client_certificates`; without it only `self_signed_tls_client_auth` is offered. |
| `registration.enabled` | Turn on [dynamic client registration](oidc.md#dynamic-client-registration) at `/register`. Off by default. |
| `registration.software_statements` | The issuers whose [software statements](oidc.md#software-statements) registration trusts (`issuers`: each an `issuer` and its `jwks`), and whether every registration needs one (`required`). |
| `registration.initial_access_token` | Require this token (16 characters or more) as a bearer token to register. Without it anyone who can reach the server can register a client. Needs `registration.enabled`. |
| `registration.allow_local_urls` | Let clients that [registered themselves](oidc.md#dynamic-client-registration) give URLs IdPify calls at loopback, private and link-local addresses. Off by default; turn it on when the apps run on the same host or network. |
| `device_flow.enabled` | Turn on the [device flow](oidc.md#device-flow) (RFC 8628) for every client. Off by default. |
| `device_flow.interval`, `code_lifetime` | How long a device must wait between polls (default `5s`, at least `1s`) and how long a device code lasts (default `15m`, longer than the interval). Shorten them to reach `slow_down` and `expired_token` quickly in tests. |
| `cors.max_age` | How long a browser may cache a [CORS preflight](oidc.md#browser-apps-cors) answer (`Access-Control-Max-Age`), a duration in whole seconds from `0s` to `24h`. Default `600s` (10 minutes). `"0s"` sends no `Access-Control-Max-Age`, so every request is preflighted, which helps when you are changing a client's origins. |
| `ciba.enabled` | Turn on [CIBA](oidc.md#ciba) (Client-Initiated Backchannel Authentication) for every confidential client. Off by default. |
| `ciba.interval`, `request_lifetime` | How long a client must wait between polls (default `5s`, at least `1s`) and how long a request waits for the user (default `5m`, longer than the interval). |
| `log.level`, `log.format`, `log.requests` | The log's level (`debug`, `info`, `warn`, `error`; default `info`), format (`text` or `json`; default `text`) and whether every request gets a line (default `true`). See [Logging](#logging). |
| `sessions.persist` | Keep browser sessions and refresh tokens across restarts, in `data_dir/sessions.json`. Off by default. Can't be combined with `in_memory`. See [Sessions across restarts](#sessions-across-restarts). |
| `test_mode.magic_otp` | A TOTP code accepted for every user (for automated tests). |
| `test_mode.show_totp_codes` | Show the current code on the MFA page. |
| `test_mode.password_grant` | Accept `grant_type=password` at the token endpoint. See [Test API](test-api.md). |
| `test_mode.api_key` | Turn on the [test API](test-api.md) under `/test/`, for requests that send this key (16 characters or more) as a bearer token. Take it from an environment variable. |
| `password_hashing.iterations` | The PBKDF2-SHA256 iterations of the password hashes IdPify makes (1000 to 10000000, default 210000, the OWASP recommendation). Lower it on a test server with many users: every sign-in, seeded user and [bulk import](test-api.md#many-users) hashes faster, and the start logs a warning and the overview shows it. Hashes already stored keep the cost they were made with and still verify. Never lower it where real passwords are used. |
| `users`, `clients`, `service_providers` | Seed data. How they are applied on start depends on `seed_mode`. Each username (in any letter case, and not the admin's), `client_id` and `entity_id` may appear once. A start refuses an `admin` block, or a user in `seed_mode: "overwrite"`, whose username is an account made through [Firebase sign-up](profiles.md#signing-in-with-the-firebase-client-sdks): taking it over would hand the seed's rights to whoever signed up. Delete that account or choose another username. |
| `lockout` | [Account lockout](faults.md#account-lockout): `{"attempts": 5, "duration": "1m"}` locks an account for `duration` (1s to 24h) after `attempts` (1 to 100) wrong passwords in a row. With `max_duration` (from `duration` to 24h) each lockout after the first lasts twice as long as the one before, up to it. Leave it out to never lock accounts. Lockouts are in memory: a restart or `/test/reset` unlocks every account. The [test API](test-api.md) can change the settings while IdPify runs. |
| `rate_limits` | [Rate limits](faults.md#rate-limits) in effect from start: a list of `{"endpoints": [...], "limit": 60, "window": "1m"}`, optionally with `client_id`. Checked at start like `outages` (`rate_limits[0]` names a bad one). A restart or `/test/reset` makes them the rate limits in effect again, with nothing counted. |
| `outages` | [Outages](faults.md#outages) in effect from start: a list of `{"endpoints": [...], "mode": "...", ...}` with the settings described there. Checked at start: an invalid one stops it, naming its position (`outages[0]`) and the problem. A `client_id` must be one of `clients`. Unlike seed entries they are not stored: a restart or `/test/reset` makes them the outages in effect again. |
| `snapshot` | Written by a [state snapshot](test-api.md#snapshots): `{"version": 1, "name", "created_at", "sessions"}`. A server started from a snapshot file loads its `sessions` (sessions, refresh tokens and opaque access tokens) unless a persisted sessions file exists. Leave it to the snapshot; a configuration of your own does not need it. |
| `provisioning` | [SCIM provisioning](provisioning.md) targets, seeded like clients (created when missing; set again with `seed_mode` `overwrite`). Their keys are listed in that section. |

## Users

| Key | Purpose |
|---|---|
| `username`, `password` | Login credentials. A user without a password can only sign in with a passkey. |
| `id` | A fixed user ID: the OIDC `sub` and the persistent SAML NameID. 1 to 64 letters, digits, `.`, `_`, `~` or `-`, unique across users and the admin. Without it the ID is random, which with `in_memory` means a new one on every start. If a stored user with the same username has another ID, the server refuses to start rather than rename it. |
| `disabled` | The user exists but cannot sign in. |
| `email`, `name`, `groups`, `claims` | Profile data. `claims` is a free-form object that ends up in ID tokens and SAML attributes. |
| `admin` | Give the user access to the admin UI. |
| `mfa` | `required` forces a second factor for this user; `optional` (or empty) does not. |
| `totp_secret` | Pre-enroll TOTP with a fixed base32 seed. |
| `ciba_user_code` | The user's [CIBA user code](oidc.md#ciba), which clients with `backchannel_user_code_parameter` must send. At least 4 characters; stored hashed. |
| `password_hash`, `ciba_user_code_hash` | Stored hashes instead of `password` and `ciba_user_code`, as an [export with credentials](#exporting-the-configuration) writes them (`pbkdf2-sha256$<iterations>$<salt>$<key>`). Giving both forms of one, or a hash in another form, stops startup naming the user. |
| `consents`, `created_at` | The scopes the user has granted each client, by client ID (`{"web": ["openid", "profile"]}`; each must be one of `clients`), and the user's creation time. [Snapshots](test-api.md#snapshots) write both; a consent seeded here is not asked for again. |
| `passkeys` | Stored passkeys, as an export with credentials writes them: a list of `{"id", "name", "public_key", "alg", "sign_count", "aaguid", "user_verified", "backup_eligible", "created_at"}`, the public key as base64 DER (PKIX) and `alg` -7 (ES256), -257 (RS256) or -8 (EdDSA). A passkey works only for the same relying party (the issuer's host). Without `passkeys` a user's registered passkeys are kept. |

## Clients

| Key | Purpose |
|---|---|
| `client_id` | Required. |
| `client_secret` | Required unless `public` is true or `token_endpoint_auth_method` is `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth` (then it is refused). With `client_secret_jwt`, at least 32 characters. |
| `public` | Public client: no secret, PKCE. |
| `name` | Display name. |
| `redirect_uris`, `post_logout_redirect_uris` | Allowed redirect targets. |
| `mfa` | `optional`, `required` or `none`. |
| `fault` | `expired`, `wrong_audience`, `wrong_issuer`, `bad_signature`, `missing_nonce`, `wrong_nonce`, `unknown_kid` (validly signed, but with a `kid` that is not in the JWKS), `wrong_hash` (`at_hash` and `c_hash` that don't match), or the [algorithm faults](signing-keys.md#algorithm-faults) `alg_none`, `alg_hs256`, `alg_hs256_secret` (needs a client secret) and `wrong_alg`. With a [DPoP](oidc.md#dpop) proof only: `dpop_wrong_jkt` or `dpop_no_cnf`. For [certificate-bound](oidc.md#mutual-tls) tokens only: `mtls_wrong_x5t` or `mtls_no_cnf`. For [logout tokens](oidc.md#back-channel-logout) only: `logout_expired`, `logout_wrong_audience`, `logout_wrong_issuer`, `logout_bad_signature` or `logout_nonce`. For [front-channel logout](oidc.md#front-channel-logout) only: `frontchannel_wrong_iss` or `frontchannel_wrong_sid`. For [CIBA](oidc.md#ciba) pings only: `ciba_ping_wrong_token` or `ciba_ping_missing`. With the [Cognito profile](profiles.md#replacing-amazon-cognito) only: `cognito_wrong_token_use`. With the [Google profile](profiles.md#replacing-google-sign-in) only: `google_wrong_hd`, `google_email_unverified`, `google_issuer_without_scheme` or `google_no_refresh_token`. With the [Firebase profile](profiles.md#replacing-firebase-authentication) only: `firebase_wrong_project`. With the [Okta profile](profiles.md#replacing-okta) only: `okta_scp_string` or `okta_missing_groups`. With the [Keycloak profile](profiles.md#replacing-keycloak) only: `keycloak_no_audience` or `keycloak_missing_roles`. With the [Apple profile](profiles.md#replacing-sign-in-with-apple) only: `apple_string_booleans` or `apple_no_user`. With the [B2C profile](profiles.md#replacing-azure-ad-b2c) only: `b2c_wrong_policy` or `b2c_acr_policy`. With the [AD FS profile](profiles.md#replacing-ad-fs) only: `adfs_access_issuer` or `adfs_no_upn`. With the [GitHub profile](profiles.md#replacing-github) only: `github_null_email` or `github_unverified_email`. With the [Auth0 profile](profiles.md#replacing-auth0) only: `auth0_missing_audience`, `auth0_missing_permission` or `auth0_wrong_org`. Leave empty for correct behavior. |
| `backchannel_logout_uri` | Where the app receives [logout tokens](oidc.md#back-channel-logout). Absolute `http` or `https`, no fragment. Empty: nothing is sent. |
| `backchannel_logout_session_required` | Stored and returned in registration. Logout tokens always carry `sid`. |
| `frontchannel_logout_uri` | Loaded in a hidden frame on the signed-out page ([front-channel logout](oidc.md#front-channel-logout)). Absolute `http` or `https` with a plain host name or IP address and an optional port; no user info, no fragment. Empty: no frame. |
| `frontchannel_logout_session_required` | `true` adds `iss` and `sid` to the frame's URL. |
| `consent` | `true` makes users agree on a [consent page](oidc.md#consent) before the app gets their data. Off by default. |
| `required_scopes` | Scopes the [consent page](oidc.md#consent) shows without a checkbox, like `openid`: `["email"]`. The user can allow or decline them but not uncheck them. Only requested scopes are granted. |
| `api_scopes` | Scope names this client exposes as an [API](oidc.md#apis-and-token-exchange), e.g. `["access_as_user"]`. No spaces or `/`, not `.default`. Empty: not an API. |
| `token_exchange` | `true` lets this confidential client [exchange](oidc.md#apis-and-token-exchange) a user's access token for one addressed to an API. Off by default. |
| `implicit_id_token`, `implicit_access_token` | `true` allows the [implicit and hybrid](oidc.md#implicit-and-hybrid-flows) response types that return an ID token, or an access token, from the authorization endpoint. Off by default. |
| `jwks_uri` | Where the client's public keys are fetched from, instead of `jwks` (not both): an absolute http or https URL. See [Keys from a URL](oidc.md#keys-from-a-url). |
| `request_uris` | The URLs the client's [request objects are fetched from](oidc.md#request-objects-by-reference) when an authorization request names one as `request_uri`: absolute http or https URLs without user info. |
| `jwks` | The client's public signing keys, a JWK set object (`{"keys": [...]}`): RSA of 2048 to 8192 bits, EC P-256 or P-384, or OKP Ed25519, no private parts, `use` absent or `sig` (or `enc` on an RSA key, the key [ID tokens are encrypted](oidc.md#encrypted-id-tokens-and-signed-userinfo) to, which never verifies a signature), a distinct `kid` on each when there are several. For [key-based clients](oidc.md#key-based-clients) and [signed request objects](oidc.md#signed-request-objects). |
| `token_endpoint_auth_method` | `private_key_jwt`: the client [authenticates](oidc.md#key-based-clients) with an assertion signed by one of its `jwks` keys, and has no secret. `client_secret_jwt`: an [assertion MACed with its secret](oidc.md#secret-signed-assertions) (HS256), never the secret itself. `tls_client_auth` and `self_signed_tls_client_auth`: the client's [TLS client certificate](oidc.md#mutual-tls), from a CA or registered in `jwks`; both need `tls.client_certificates`. Absent: a secret, or none for a public client. |
| `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, `tls_client_auth_san_email` | For `tls_client_auth`, exactly one of them: the subject DN (RFC 4514) or the subject alternative name the client's certificate must hold. Refused with any other method. |
| `tls_client_certificate_bound_access_tokens` | `true` makes every token request need the client's TLS certificate and binds the access tokens to it (`cnf.x5t#S256`); see [Mutual TLS](oidc.md#mutual-tls). Needs `tls.client_certificates`. Off by default. |
| `require_signed_request_object` | `true` refuses authorization requests that are not a [signed request object](oidc.md#signed-request-objects) (`invalid_request`). Off by default. |
| `require_pushed_authorization_requests` | `true` refuses authorization requests that were not [pushed](oidc.md#pushed-authorization-requests) to `/par` first (`invalid_request`). Off by default. |
| `fapi` | `2.0` or `2.0-message-signing` makes the client a [FAPI 2.0](oidc.md#fapi-20) client, with the profile's requirements for the client and its requests. Absent: an ordinary client. |
| `dpop_bound_access_tokens` | `true` makes every token request need a [DPoP](oidc.md#dpop) proof (`invalid_dpop_proof` without one), and refuses response types that return an access token from the authorization endpoint. Off by default. |
| `dpop_nonce` | `true` makes this client's [DPoP](oidc.md#dpop) proofs carry a nonce the server issued (`use_dpop_nonce` and a `DPoP-Nonce` header otherwise). Off by default. |
| `id_token_signed_response_alg` | `RS256` (default), `PS256`, `ES256`, `RS384`, `RS512`, `ES384`, `EdDSA` or `HS256`: signs this client's ID tokens and [logout tokens](oidc.md#back-channel-logout). Must be an [enabled algorithm](signing-keys.md#signing-algorithms). `HS256` keys them with `client_secret`, which must then have at least 32 characters; see [HS256 ID tokens](signing-keys.md#hs256-id-tokens). |
| `access_token_signed_response_alg` | `RS256` (default), `PS256`, `ES256`, `RS384`, `RS512`, `ES384` or `EdDSA`: signs access tokens addressed to this client, its own or, for an [API](oidc.md#apis-and-token-exchange), those other clients get for it. Must be an enabled algorithm. |
| `authorization_signed_response_alg` | `RS256` (default) or another enabled algorithm but `HS256`: signs this client's [JARM](oidc.md#signed-authorization-responses-jarm) authorization responses (`response_mode=query.jwt` and the others). |
| `userinfo_signed_response_alg` | An enabled algorithm but `HS256`: userinfo answers this client with a [signed JWT](oidc.md#encrypted-id-tokens-and-signed-userinfo) (`application/jwt`) instead of JSON. Unset by default (JSON). |
| `id_token_encrypted_response_alg` | `RSA-OAEP` or `RSA-OAEP-256`: this client's ID tokens are [encrypted](oidc.md#encrypted-id-tokens-and-signed-userinfo) to its RSA key with `use` `enc` (in `jwks` or at `jwks_uri`). Unset by default. |
| `id_token_encrypted_response_enc` | `A128CBC-HS256` (default), `A256CBC-HS512`, `A128GCM` or `A256GCM`: the content encryption of its encrypted ID tokens. Only with `id_token_encrypted_response_alg`. |
| `allowed_origins` | Origins whose JavaScript may call this client's endpoints from the browser ([CORS](oidc.md#browser-apps-cors)), besides the origins of its redirect URIs: `["http://localhost:5173"]`. Each is `scheme://host[:port]` (`http` or `https`), without a path; a trailing `/` is dropped. A subdomain wildcard such as `https://*.preview.example.com` allows one label in its place ([details](oidc.md#browser-apps-cors)). `*` alone only with `allow_any_origin`. |
| `claims_parameter` | How far the [`claims` request parameter](oidc.md#claims-parameter) reaches: `claims` (the default) issues requested claims beyond the granted scopes, after consent when the client asks for it; `scopes` issues only claims a granted scope covers. |
| `empty_groups` | `true` gives a user without groups `"groups": []` in the ID token and userinfo wherever the scope (`groups` or `profile`) would carry the claim, instead of leaving it out, to test that the app handles both forms. Default `false`. |
| `allow_any_origin` | `true` lets every origin except `null` call this client's endpoints from the browser; the origin is echoed, never `*`. For quick local tests. Off by default. |
| `backchannel_token_delivery_mode` | [CIBA](oidc.md#ciba) delivery mode: `poll` (default) or `ping`. `push` is not supported. |
| `backchannel_client_notification_endpoint` | Where a `ping` client is told that the user has answered. Absolute `http` or `https`, no fragment; required for `ping`, kept and ignored for `poll`. |
| `backchannel_user_code_parameter` | `true`: the client's CIBA requests must carry the user's `ciba_user_code` as `user_code`. |
| `backchannel_authentication_request_signing_alg` | The client signs its CIBA requests with this algorithm (`RS256`, `RS384`, `RS512`, `PS256`, `ES256`, `ES384` or `EdDSA`) and its `jwks` or `jwks_uri`; unsigned requests are then refused. Absent: signed requests are accepted, not required. |

## Service providers

| Key | Purpose |
|---|---|
| `entity_id`, `acs_urls` | Required. The first ACS URL is the default. |
| `name` | Display name. |
| `nameid_format` | `email` (default), `persistent`, `transient` or `unspecified`. |
| `mfa` | `optional`, `required` or `none`. |
| `sign_response` | Also sign the Response (the Assertion is always signed). |
| `certificate` | The SP's signing certificate (PEM), used to verify its requests. |
| `require_signed_requests` | Reject unsigned AuthnRequests and LogoutRequests, and treat an unsigned LogoutResponse as not confirmed. A LogoutRequest over [SOAP](saml.md#soap-single-logout) must be signed in any case. |
| `slo_url`, `slo_binding` | Single Logout endpoint and binding (`redirect` or `post`). |
| `slo_soap_url` | SOAP logout endpoint, an absolute `http` or `https` URL. When set, IdPify sends this SP's LogoutRequests there directly instead of through the browser. See [SOAP Single Logout](saml.md#soap-single-logout). Empty (default): never contacted by SOAP. |
| `encrypt_assertions` | Encrypt the assertion for this SP. |
| `encrypt_nameid` | Send the NameID as an `EncryptedID`, in assertions and in logout requests to this SP. See [encrypted NameIDs and attributes](saml.md#encrypted-nameids-and-attributes). |
| `encrypt_attributes` | Send each attribute as its own `EncryptedAttribute`. |
| `encryption_certificate` | Certificate to encrypt to (assertions, NameID, attributes). Defaults to `certificate`. |
| `encryption_method` | `aes256-gcm` (default), `aes128-gcm`, `aes256-cbc` or `aes128-cbc`. |
| `key_transport` | `rsa-oaep-mgf1p` (default) or `rsa-oaep`. |
| `fault` | `expired`, `wrong_audience`, `wrong_issuer`, `bad_signature` or `unsigned`. Leave empty for correct behavior. |

The config format is JSON because the standard library has no YAML parser.

## Environment variables

Any string value in the file can take values from the environment, so secrets and per-environment URLs stay out of the file:

| Write | Gives |
|---|---|
| `"${NAME}"` | The variable `NAME`. Startup fails, naming it, when it is not set. |
| `"${NAME:-default}"` | `NAME`, or `default` when `NAME` is unset or empty. |
| `"https://${HOST}:${PORT}/cb"` | Several variables and plain text in one value. |
| `"$${"` | A literal `${`. A `$` on its own needs no escaping, so `"pa$word"` stays as it is. |

Variable names are letters, digits and underscores, starting with a letter or underscore. Only string values are substituted; keys, numbers and booleans (such as `in_memory`) are not. A value is inserted as text, so a variable can't add keys or change the file's structure.

## Logging

IdPify logs to standard error. Three settings shape it:

| Setting | Flag | Variable | Values |
|---|---|---|---|
| `log.level` | `-log-level` | `IDPIFY_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |
| `log.format` | `-log-format` | `IDPIFY_LOG_FORMAT` | `text` (default), `json` (one object per line, with `time`, `level` and `msg`) |
| `log.requests` | | | `true` (default): one `http` line per request with `method`, `path`, `status`, `dur`, and `client_id` when the request named a client; `false`: none. Static assets get no line, and the query string is never logged. |

A flag wins over its variable, and both win over the file, so a container or a CI job can turn on debug output without changing the configuration. A value not in the list stops startup, naming the setting, flag or variable.

- **Request IDs:** every answer carries `X-Request-Id`, and every log line written while handling the request has it as `request_id`; the error page shows it too. A request that sends its own `X-Request-Id` (1 to 64 letters, digits, `.`, `_` or `-`) keeps it, so a test can find its requests in IdPify's log; any other value is replaced.
- **Trace context:** a request with a valid W3C `traceparent` (as OpenTelemetry and other tracing libraries send) gets its trace ID as `trace_id` in every log line, and the calls IdPify makes to apps while handling it (back-channel logout, SOAP logout, SCIM provisioning, `jwks_uri` and `request_uri` fetches, CIBA pings) continue the trace: `traceparent` with the same trace ID and a new parent ID, and `tracestate` as received. IdPify exports no traces and starts none, so calls made without an incoming trace (provisioning cycles, requests without the header) carry no trace headers. An invalid `traceparent` is ignored.
- **Refusals at `debug`:** each refused request gets a `refused` line with the `status`, the `error` and `error_description` the app was told (or the message of the page shown), and the `client_id` when the request named one. This is the first place to look when an app fails against IdPify: the description names the check that failed. Errors on pages (an unknown client, a wrong password) and SAML error responses are included.
- **What is never logged:** client secrets, passwords, authorization codes, tokens, client assertions and query strings, at any level.

## Configuration in an environment variable

Instead of a file, the whole JSON configuration can be in the environment variable `IDPIFY_CONFIG`, for setups that cannot mount a file, such as [CI service containers](ci.md#service-containers). It is read with the same rules as a file: one JSON object, unknown keys refused, `${NAME}` substitution, defaults and validation. Errors name `IDPIFY_CONFIG` where they would name the file. Relative paths in it (`data_dir`, `signing.key`, …) are relative to the working directory.

IdPify takes its configuration from exactly one source:

| `-config` | `IDPIFY_CONFIG` | Configuration |
|---|---|---|
| not given | not set | `config.json` in the working directory. When it is missing, startup fails naming both `-config` and `IDPIFY_CONFIG`. |
| given | not set | That file. |
| not given | set | The variable. A `config.json` in the working directory is ignored, with a warning in the log. |
| given | set | None: startup fails naming both. |
| either | set but empty or only whitespace | None: startup fails with `IDPIFY_CONFIG is set but empty`, so a CI variable that did not resolve doesn't fall back to a file. |

The "idpify listening" line names the source (`config=IDPIFY_CONFIG` or `config=<path>`). Neither the log nor an error message quotes the configuration.

Keep the secrets in their own variables and refer to them with `${NAME}`: CI systems mask secret variables in their logs, and the variable's value is visible to anyone who can inspect the container or process (`docker inspect`), as a mounted file is to anyone who can read it. Linux limits one environment variable to 128 KiB; a larger configuration needs a file.

## Exporting the configuration

The admin UI's **Export** page downloads the running server as a `config.json`: every setting as loaded, the admin block, and the users, OIDC clients, SAML providers and provisioning targets as they are now, with the changes made in the admin UI and through the test API. The [test API](test-api.md) answers the same file at `GET /test/config`. A server started from it begins where this one is.

- **Without credentials** (the default), every secret is a `${NAME}` variable for you to set: `IDP_ADMIN_PASSWORD`, `IDP_TEST_API_KEY`, `IDP_REGISTRATION_TOKEN`, `IDP_FIREBASE_API_KEY`, and per entry `IDP_USER_<USERNAME>_PASSWORD`, `IDP_USER_<USERNAME>_CIBA_CODE`, `IDP_CLIENT_<CLIENT_ID>_SECRET` and `IDP_SCIM_<TARGET_ID>_TOKEN` (upper case, other characters as `_`). The Export page lists the ones the file uses. Passkeys and TOTP seeds are left out, so those users enrol again.
- **With credentials** (the page's checkbox, or `?credentials=true`), the file holds the stored password hashes (`password_hash`), TOTP seeds, passkeys (`passkeys`), client secrets, SCIM tokens and the test API key, so every password, TOTP code and passkey works on the new server (passkeys only at the same issuer host). Keep such a file as secret as the passwords themselves.
- Settings are written with their loaded values: a setting written as `${NAME}` in the original file (such as `issuer`) comes out as its value, except the secrets above. Text that looks like a variable is written as `$${`, so it loads unchanged. Values equal to their default are written out too.
- [Snapshots](test-api.md#snapshots) are this export with credentials plus the state: consents, outages, rate limits and lockout in force, and optionally the sessions.
- Not exported, as they are state rather than configuration: consents, sessions, tokens, lockouts, outages and rate limits added while running, the admin's own passkeys and TOTP, a registered client's registration (it becomes a plain client), and the last-used TOTP step.

## Sessions across restarts

With `"sessions": {"persist": true}`, a restart of IdPify no longer signs everyone out. Use it to test that your app keeps working when its identity provider is redeployed or its container restarts.

- **Kept:** browser sessions (the user, how they signed in, `auth_time`, the apps they signed in to and what SAML Single Logout needs) and refresh tokens, each until it expires. A browser that was signed in still is, and a refresh token issued before the restart can still be redeemed once.
- **Also kept under the [Google profile](profiles.md#replacing-google-sign-in):** its opaque access tokens, so an app's stored access token still works at userinfo and tokeninfo.
- **Not kept:** sign-ins in progress, authorization codes, apps' pending requests and logouts in progress. A user in the middle of signing in starts over.
- **Ended stays ended:** the file is written as soon as a session or refresh token is created, changed or ended, so logging out, revoking a session or token, and `/test/reset` are not undone by a restart, even after a crash. A session of a user who was disabled or deleted while IdPify was stopped is refused.
- **Changes from the configuration file count:** a start that changes a user through the file (the `admin` block, or a user in `seed_mode: "overwrite"`) ends that user's saved sessions and tokens as the same change in the admin UI does. A disabled or deleted user's sessions are removed and their refresh tokens end (under the Entra, Okta, Auth0 and Google profiles a disabled user's refresh tokens work again once the user is enabled, as there). A password changed by the file is an administrator setting it: the user's saved sessions end, and under the [Entra profile](profiles.md#replacing-entra-id) it revokes the user's refresh tokens of public clients (`AADSTS50173`); other profiles keep them, as in the admin UI. A user created again under the same configured `id` (for example after `store.json` was deleted) gets none of the earlier user's sessions or tokens.
- **No notifications at a start:** what a start ends is not announced to apps (no back-channel or SAML SOAP logout, no provisioning), unlike the admin UI: the apps are often not running yet when IdPify starts, and each unreachable one would delay the start. To test those notifications, disable the user in the admin UI or with the [test API](test-api.md) instead.
- **The file holds live credentials:** `data_dir/sessions.json` contains session cookie values and refresh tokens. It is written with mode 0600, like `store.json`. Don't commit it or copy it out of the test environment.
- **Damaged file:** if the file can't be read, IdPify refuses to start and leaves the file alone. Delete it to start without sessions.

Example: [`examples/run-sessions-across-restarts`](../examples/run-sessions-across-restarts/).
