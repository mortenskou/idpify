# Token exchange: an API calling another API as the user

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A web app calls API A with the user's token, and API A calls API B as the same user. API A swaps the token it got for one addressed to API B, in one of two ways:

- **RFC 8693 token exchange** (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, the user's token as `subject_token`). No refresh token, as Keycloak, Okta and Google STS do by default.
- **Entra on-behalf-of** (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `requested_token_use=on_behalf_of`, the user's token as `assertion`). With `offline_access` it also returns a refresh token, as Entra does; a refresh gives API A a new token for API B and no ID token.

In both, the new token has `aud` `api-b`, the user's `sub`, and `client_id` `api-a`. In the configuration, an API is a client with `api_scopes`, and only a confidential client with `token_exchange` may exchange; any other client gets `unauthorized_client`. See [APIs and token exchange](../../docs/oidc.md#apis-and-token-exchange).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_WEB_SECRET=test-only-web-secret \
  IDP_API_A_SECRET=test-only-api-a-secret IDP_API_B_SECRET=test-only-api-b-secret \
  IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
USER_TOKEN=$(curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"client_id": "web", "username": "alice", "scope": "api://api-a/access_as_user"}' \
  http://localhost:8080/test/token | jq -r .access_token)
curl -s -u "api-a:$IDP_API_A_SECRET" http://localhost:8080/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_TOKEN" -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope=api://api-b/read
```

`sh run.sh` makes every request and checks the tokens.

## What to expect

The user's token has `"aud": "api-a"`. The RFC 8693 token has `"aud": "api-b"`, `"scope": "read"`, `"sub": "alice-1"` and `"client_id": "api-a"`, and the answer has no refresh token. The on-behalf-of token has `"scope": "read write"` and comes with a refresh token, whose refresh gives a new token for `api-b`. The web app gets `unauthorized_client`. The script ends with `oidc-token-exchange: ok`.
