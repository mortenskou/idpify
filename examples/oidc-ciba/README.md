# CIBA: sign-in approved on another device

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Client-Initiated Backchannel Authentication (CIBA), as a call centre, a bank back office or a point-of-sale terminal uses it: the app names the user, the user approves somewhere else, and the app gets tokens.

- **Poll mode** (`bank`): the app calls `/bc-authorize` with `login_hint=alice` and a `binding_message`, and polls `/token` with the `auth_req_id`. Before alice answers it gets `authorization_pending`, and when it polls too soon `slow_down`.
- **The user's answer.** In a browser, alice approves under **Sign-in requests** on her account page. A test answers through the test API instead: `GET /test/ciba?username=alice` lists her requests, `POST /test/ciba/approve` allows one (`/test/ciba/deny` denies it).
- **Ping mode** (`pingbank`): the app also sends a `client_notification_token`. When alice answers, IdPify POSTs `{"auth_req_id": "..."}` to the client's `backchannel_client_notification_endpoint` with that token as a bearer token, and the app polls once. `receiver/` is a small Go program (standard library) that stands in for that endpoint and prints each ping.

`ciba.interval` is one second here so a test runs quickly. See [CIBA](../../docs/oidc.md#ciba).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_BANK_SECRET=test-only-bank-secret \
  IDP_PINGBANK_SECRET=test-only-pingbank-secret IDP_TEST_API_KEY=test-only-test-api-key
idpify -config config.json &
go run receiver/main.go -listen 127.0.0.1:3000 &
curl -s -u "bank:$IDP_BANK_SECRET" -d scope=openid -d login_hint=alice \
  -d binding_message="Order 4711" http://localhost:8080/bc-authorize
```

Then sign in as `alice` (`alice-pass`) at <http://localhost:8080/account/sign-in-requests> and allow it, and poll with the `auth_req_id`:

```sh
curl -s -u "bank:$IDP_BANK_SECRET" -d grant_type=urn:openid:params:grant-type:ciba \
  -d auth_req_id=<auth_req_id> http://localhost:8080/token
```

`sh run.sh` runs both modes with the test API. `RECEIVER_PORT` moves the receiver from port 3000.

## What to expect

The first poll gets `authorization_pending`, an immediate second one `slow_down`, and the poll after Allow an ID token, an access token and a refresh token. In ping mode the receiver prints `{"auth_req_id":"...","bearer":"test-only-notification-token"}` before the approval call returns, and one poll gets the tokens. The script ends with `oidc-ciba: ok`.
