# Emulation profiles, checked with curl

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

An [emulation profile](../../docs/profiles.md) makes IdPify look like a hosted identity provider: its issuer, paths, discovery documents and claims, so an app built for that provider needs only its host changed. `configs/` has one small configuration per profile, and `run.sh` starts IdPify with each and checks the provider-shaped surface:

| Profile | Discovery and issuer | Keys | Tokens |
|---|---|---|---|
| `entra` | `/{tenant}/v2.0/.well-known/openid-configuration`, issuer `{issuer}/{tenant}/v2.0` | `/{tenant}/discovery/v2.0/keys` | `/{tenant}/oauth2/v2.0/token`: `tid`, `ver` `2.0` |
| `cognito` | `/{pool}/.well-known/openid-configuration`, issuer `{issuer}/{pool}` | `/{pool}/.well-known/jwks.json` | `/test/token`: `token_use`, `cognito:username`, a refresh token without `offline_access` that `/oauth2/token` redeems; the password grant there is `unsupported_grant_type` |
| `okta` | `/oauth2/default/.well-known/openid-configuration`, issuer `{issuer}/oauth2/default` | `/oauth2/default/v1/keys` | `/oauth2/default/v1/token`: `aud` `api://default`, `scp` as a list, `cid` |
| `auth0` | `/.well-known/openid-configuration`, issuer `{issuer}/` with a trailing slash | `/.well-known/jwks.json` | `/oauth/token` with a JSON body and `audience`: `sub` `auth0\|…`, `aud` the API and `/userinfo` |
| `google` | `/.well-known/openid-configuration`, issuer `https://accounts.google.com` | `/oauth2/v3/certs`, PEM at `/oauth2/v1/certs` | `/test/token`: a 21-digit `sub`, an opaque access token that `/tokeninfo` describes; the password grant at `/token` is `unsupported_grant_type` |
| `firebase` | `/{project}/.well-known/openid-configuration`, issuer `https://securetoken.google.com/{project}` | the JWKS and the certificate map at Google's service-account paths | the Identity Toolkit's `accounts:signInWithPassword`, as the Firebase client SDKs call it: `aud` the project |
| `keycloak` | `/realms/{realm}/.well-known/openid-configuration`, issuer `{issuer}/realms/{realm}` | `/realms/{realm}/protocol/openid-connect/certs` | `/realms/{realm}/protocol/openid-connect/token`: `azp`, `aud` from the client roles, `resource_access`, a refresh token with `typ` `Refresh`, and Keycloak's `Invalid user credentials` |
| `apple` | `/.well-known/openid-configuration`, issuer `https://appleid.apple.com` | `/auth/keys` | `/test/token`: `sub` in Apple's form (`000000.<32 hex>.0000`), `nonce_supported`; the password grant at `/auth/token` is `{"error":"unsupported_grant_type"}` and nothing else |
| `b2c` | `/{tenant}.onmicrosoft.com/{policy}/v2.0/.well-known/openid-configuration`, issuer `{issuer}/{tenant_id}/v2.0/` | `/{tenant}.onmicrosoft.com/{policy}/discovery/v2.0/keys` | `/test/token`: `ver` `1.0`, `emails`, `sub` equal to `oid`; the password grant at the policy's token path is `unsupported_grant_type` with `AADB2C90086` |
| `adfs` | `/adfs/.well-known/openid-configuration`, issuer `{issuer}/adfs` and `access_token_issuer` `http://{host}/adfs/services/trust` | `/adfs/discovery/keys` | `/test/token`: `upn`, the access token issuer, `aud` `urn:microsoft:userinfo` |
| `github` | none: GitHub is OAuth 2.0 without discovery | none | `/test/token`: a `gho_` token that `/api/v3/user` answers; a wrong secret at `/login/oauth/access_token` is `incorrect_client_credentials` |

No browser is needed. For Entra ID, Okta, Auth0 and Keycloak the tokens come from the test-mode password grant (`test_mode.password_grant`) at the provider's token path, as those providers have a password grant. Cognito, Google, Apple, B2C, AD FS and GitHub have none, and their token paths refuse it as the real ones do, so those tokens come from the test API (`POST /test/token` with `test_mode.api_key`), which is not a provider path. The sign-in pages and the code flow work under every profile too. A server has one profile: run one instance per provider.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret IDP_TEST_API_KEY=test-only-test-api-key
idpify -config configs/okta.json &
curl -s http://localhost:8080/oauth2/default/.well-known/openid-configuration
```

`sh run.sh` checks every profile in turn; `sh run.sh okta auth0` checks only those.

## What to expect

For each profile, the script prints the discovery issuer, the key URL with its number of keys, and the claims it checked, such as `access token aud: api://default` for Okta or `ID token aud: demo-idpify` for Firebase. A wrong password at the Identity Toolkit gets `INVALID_LOGIN_CREDENTIALS`, Firebase's answer. The password grant at Cognito's and Google's token paths gets `unsupported_grant_type`, as there. The script ends with `emulate-providers: ok`.

The SDK examples (`emulate-*-python`, `emulate-*-node`) show each provider's own libraries against these profiles.
