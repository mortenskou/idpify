# Sessions across restarts

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

How an app copes when its identity provider is redeployed. By default a restart of IdPify signs everyone out and forgets refresh tokens. With `"sessions": {"persist": true}` (and a `data_dir`, not `in_memory`), browser sessions and refresh tokens are kept in `data/sessions.json`, so:

- a browser that was signed in still is after the restart;
- a refresh token issued before the restart can still be redeemed, once (it rotates as usual).

`config-no-persist.json` is the same without the setting, for comparison. See [Sessions across restarts](../../docs/configuration.md#sessions-across-restarts).

`data/sessions.json` holds live session cookies and refresh tokens. Don't commit it or copy it out of the test environment.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json
```

Sign in at <http://localhost:8080/account> as `alice` with `alice-pass`, stop IdPify with Ctrl+C, start it again and reload the page. `sh run.sh` does the same with `curl`, plus a refresh token, with and without persistence.

## What to expect

With persistence the account page answers 200 after the restart, and the refresh token from before it gives new tokens; used a second time it gets `invalid_grant`. Without persistence the account page sends the browser to the sign-in page (303) and the refresh token gets `invalid_grant`. The script ends with `run-sessions-across-restarts: ok`.
