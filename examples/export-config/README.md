# Export the configuration and start again from it

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

What a test sets up while IdPify runs lives in IdPify's store. [Exporting the configuration](../../docs/configuration.md#exporting-the-configuration) turns it back into a `config.json`. `run.sh`, with `curl` and `jq`:

1. starts IdPify and adds the user `dave` through the test API;
2. fetches `GET /test/config`, where dave's password is the variable `${IDP_USER_DAVE_PASSWORD}`, and `GET /test/config?credentials=true`, where it is dave's stored `password_hash`;
3. starts IdPify again from the export with credentials: dave and alice sign in with their passwords (the test-mode password grant).

In the admin UI the same file is on the Export page.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_TEST_API_KEY=test-only-test-api-key IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" "http://localhost:8080/test/config?credentials=true" > exported.json
```

`sh run.sh` does all three steps and stops IdPify.

## What to expect

Each step prints what it checked, such as `dave signs in: Bearer`. The script ends with `export-config: ok`.
