# Bulk users: many test users in one call

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Load tests and apps that page through users need many accounts. The test API [creates them in one call](../../docs/test-api.md#many-users), and [`password_hashing.iterations`](../../docs/configuration.md) lowers the cost of each password hash, which is what makes creating and signing in thousands of users slow. `run.sh`, with `curl` and `jq`:

1. generates 1000 users, `load0001` to `load1000` with the passwords `pw-0001` to `pw-1000`, and signs one in;
2. imports `carol` and `dave` from a CSV file, with groups and a claim;
3. imports a file that also has `alice`, who exists: 409, and `erin` from the same file is not created.

The configuration sets 2000 iterations instead of the default 210000; IdPify logs a warning at start and the admin overview shows it. In the admin UI the same is on the Users page, as Import and Generate.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_TEST_API_KEY=test-only-test-api-key IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"count": 1000, "username": "load{n}", "password": "pw-{n}"}' http://localhost:8080/test/users/generate
```

`sh run.sh` does all three steps and stops IdPify.

## What to expect

Each step prints what it checked, such as `load0500 signs in: Bearer`. The script ends with `ci-bulk-users: ok`.
