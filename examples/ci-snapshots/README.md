# Snapshots: prepare a state once, restore it before each test

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A test suite often needs more than the configuration file gives: a user created during setup, a client set to a fault, an outage. [Snapshots](../../docs/test-api.md#snapshots) save that state once; restoring it before each test takes one call. `run.sh`, with `curl` and `jq`:

1. prepares a state through the test API (the user `dave`, the client `app` set to the `wrong_audience` fault, an outage at userinfo) and saves it as the snapshot `prepared`;
2. calls `/test/reset`: dave is gone, the snapshot is kept;
3. restores `prepared`: dave signs in again, the client has its fault and the outage is back;
4. downloads the snapshot (a configuration file with a `snapshot` block), uploads it as `copy` and deletes `prepared`.

In the admin UI the same is on the Snapshots page.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_TEST_API_KEY=test-only-test-api-key IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" -d '{"name": "prepared"}' http://localhost:8080/test/snapshots
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/snapshots/prepared/restore
```

`sh run.sh` does all four steps and stops IdPify.

## What to expect

Each step prints what it checked, such as `dave signs in: Bearer`. The script ends with `ci-snapshots: ok`.
