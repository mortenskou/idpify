# The device flow

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

How a command-line tool, a TV or another device without a browser signs a user in with the OAuth 2.0 Device Authorization Grant (RFC 8628):

1. the device calls `/device_authorization` and shows the user a code and the page `/device`;
2. it polls `/token` with the device code. Before the user answers it gets `authorization_pending`, and when it polls sooner than `interval` it gets `slow_down`, which adds 5 seconds to its interval;
3. the user enters the code at `/device` in a browser, signs in, and chooses **Allow** on a page that names the app and the code;
4. the next poll gets the tokens, and the device code works once.

The configuration turns the flow on with `device_flow.enabled`, and shortens `interval` to one second so a test runs quickly. `run.sh` plays the device with `curl`, and the user's browser with `curl` and a cookie jar. See [Device flow](../../docs/oidc.md#device-flow).

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password
idpify -config config.json &
curl -s -d client_id=cli -d scope="openid offline_access" http://localhost:8080/device_authorization
```

Open the `verification_uri_complete` from the answer, sign in as `alice` with `alice-pass` and choose Allow. Then poll with the `device_code`:

```sh
curl -s -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=cli \
  -d device_code=<device_code> http://localhost:8080/token
```

`sh run.sh` does all of it, and checks each answer.

## What to expect

The first poll gets `authorization_pending` and an immediate second one `slow_down`. After Allow, the poll gets an ID token, an access token and a refresh token (the scope has `offline_access`). Polling with the same device code again gets `invalid_grant`. The script ends with `oidc-device-flow: ok`.

To see `expired_token`, set `"code_lifetime": "3s"` and poll after that.
