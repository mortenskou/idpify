# Client credentials for an API

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Service-to-service calls without a user. In IdPify an API is a client with `api_scopes`; here the `orders` API exposes `read` and `write`. The `reporting` service gets a token for it with the client credentials grant:

- `scope=api://orders/.default` asks for all of the API's scopes; `api://orders/read` for one;
- the access token's `aud` is `orders`, its `scope` the API's scope names, and `client_id` the service that asked;
- a scope that the API does not expose is `invalid_scope`, and a wrong secret `invalid_client`.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_REPORTING_SECRET=test-only-reporting-secret \
  IDP_ORDERS_SECRET=test-only-orders-secret
idpify -config config.json &
curl -s -u "reporting:$IDP_REPORTING_SECRET" -d grant_type=client_credentials \
  -d scope=api://orders/.default http://localhost:8080/token
```

`sh run.sh` makes each request and checks the answers.

## What to expect

The token response has `"token_type": "Bearer"`, `"scope": "api://orders/.default"` and no refresh token. The access token has `"aud": "orders"`, `"scope": "read write"` and `"client_id": "reporting"`. `api://orders/delete` gets 400 `invalid_scope`. The script ends with `oidc-client-credentials: ok`.
