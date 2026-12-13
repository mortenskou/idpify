# SCIM provisioning to an app

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify as a SCIM 2.0 client, as Entra ID's app provisioning: it pushes users and groups to the app's SCIM server, and every change arrives before the call that made it returns. See [Provisioning (SCIM)](../../docs/provisioning.md).

`receiver/main.go` stands in for the app's SCIM server, in Go with the standard library: users and groups in memory under `/scim/v2`, a bearer token required, and one log line per request. Two targets point at it:

- `app` provisions the members of `app-users`, and the group itself (`scope_groups`, `provision_groups`); bob is not in scope;
- `app-wrong-token` has the `wrong_token` fault: it sends another token, which the receiver must refuse.

`run.sh` provisions the users in scope ("Provision now"), creates dave in `app-users` through the test API, changes his name, disables him, and reads what the app holds through its SCIM API. Then it prints IdPify's provisioning log.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_TEST_API_KEY=test-only-test-api-key \
  SCIM_TOKEN=test-only-scim-token
go run receiver/main.go -listen 127.0.0.1:3000 &
idpify -config config.json &
curl -s -X POST -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/provisioning/app/sync
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"username": "dave", "password": "dave-pass", "email": "dave@example.test", "groups": ["app-users"]}' \
  http://localhost:8080/test/users
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" http://localhost:8080/test/provisioning/app/log
```

The admin UI shows the same log under Provisioning. `sh run.sh` runs every step with checks; `APP_PORT` changes the receiver's port (default 3000).

## What to expect

"Provision now" answers `{"target":"app","succeeded":5,"failed":0}`: alice is looked up and created, and `app-users` is looked up, created and filled. Creating dave answers `succeeded` for `app` and `"failed": 1` for `app-wrong-token`, whose request the receiver refused with 401. After the change and the disabling, the app has dave with `"displayName": "Dave Example"` and `"active": false`. The log lists each request with its method, path and status, newest first. The script ends with `scim-receiver: ok`.
