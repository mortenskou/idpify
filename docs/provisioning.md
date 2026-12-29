# Provisioning (SCIM)

Provisioning users and groups to your app over SCIM 2.0: the target settings, what is sent and when, and the test API for it.

IdPify can push users and groups to your app's SCIM 2.0 server, as Entra ID's app provisioning does: IdPify is the SCIM client, your app the server. Unlike Entra, which works in cycles of up to 40 minutes, every change is sent before the page or API call that made it returns, so a test can check the app right away.

```json
"provisioning": [
  {"id": "app", "name": "My app", "base_url": "http://localhost:3000/scim/v2", "token": "${SCIM_TOKEN}",
   "scope_groups": ["app-users"], "provision_groups": true}
]
```

| Setting | Meaning |
|---|---|
| `id` | Names the target in the admin UI and the test API. Required, unique. |
| `name` | Display name. |
| `enabled` | Default `true`. A switched-off target is sent nothing and keeps what it knows; a sync after switching it on catches up. |
| `base_url` | Entra's "Tenant URL": absolute `http` or `https`, without user info, query or fragment. Requests go to `/Users` and `/Groups` below it. |
| `token` | Entra's "Secret token", sent as `Authorization: Bearer`. Without one, requests have no `Authorization` header. |
| `scope_groups` | Only members of these groups are provisioned. Empty: all users. |
| `provision_groups` | Also create groups and keep their members in step: every group a provisioned user has, or only the scope groups when they are set. |
| `deprovision` | `disable` (default, Entra's behaviour: `active` set to `false`) or `delete` (`DELETE`). |
| `patch_style` | `standard` (default) or `entra`, see below. |
| `external_id` | What `externalId` carries: `mail_nickname` (default, as Entra's default mapping) or `object_id` (the user ID; the Entra object ID under the [Entra profile](profiles.md#replacing-entra-id)). |
| `fault` | `wrong_token` or `no_token`, see below. |

Targets are seeded like clients: created if missing, kept as edited in the admin UI, overwritten with `seed_mode: overwrite`. Starting IdPify, `/test/reset`, and adding, editing or deleting a target send nothing; deleting one leaves the app's users and groups as they are.

**Attribute mapping** (Entra's default, fixed):

| SCIM attribute | From |
|---|---|
| `userName` | username |
| `active` | not disabled |
| `displayName`, `name.formatted` | display name |
| `name.givenName`, `name.familyName` | claims `given_name`, `family_name` |
| `title` | claim `job_title` |
| `emails[type eq "work"].value` | email |
| `externalId` | the mail nickname: claim `mail_nickname`, else the username up to its `@`. With `external_id: "object_id"`, the user's ID, or under the [Entra profile](profiles.md#replacing-entra-id) the Entra object ID, as in the `oid` claim |
| enterprise `employeeNumber`, `department`, `costCenter`, `organization`, `division` | claims of the same names |
| enterprise `manager` | claim `manager`, the manager's username: sent as `{"value": "<the manager's ID in the app>"}` |

Only string claims are sent, and empty values are left out. The manager is sent only once the manager is in the app at the same target: a user provisioned first gets it later, in a PATCH, when the manager is created there; it is removed when the manager is deleted from the app or the claim changes, and left out when the claim names nobody or the user themself. A manager deprovisioned with `disable` stays in the app, and so does the reference. Renaming the manager breaks the reference until the claim is changed too. Groups are sent with `displayName` and `members`. Every resource carries the core and enterprise user schemas.

**What is sent, and when:**
- **A user is created, changed, disabled, enabled or deleted** in the admin UI or through the test API, or signs up through the [Firebase toolkit](profiles.md#signing-in-with-the-firebase-client-sdks): the user is reconciled at every enabled target. The first time, IdPify looks the user up by `userName` and adopts a match (also after a `409`), or creates it with `POST`; it records the app's ID and what it sent. After that it sends only what changed, as one `PATCH` (`replace` for new values, `remove` for values that are gone), and nothing when nothing mapped changed. A `404` for a recorded user means the app lost it: IdPify forgets the ID and creates it again.
- **A user leaves the scope or is deleted:** deprovisioned, with `active: false` or `DELETE`. A disabled user is still in scope and is sent `active: false`.
- **Groups:** looked up by `displayName` (with `excludedAttributes=members`), created without members, then members are added and removed with `PATCH`. Groups are never deleted.
- **Provision now** (admin UI or test API): every user and group, as above. **Restart provisioning** forgets the recorded IDs first and looks everything up again; nothing is deleted.
- **On demand:** one user and that user's groups, or one user deprovisioned at that app (the user stays as it is in IdPify).

**Delivery:** synchronous, one target at a time and one request at a time per target, 5 seconds per request, no redirects followed, no retries, answers read up to 64 KiB. A target that can't be reached gets no further requests in that run; they are logged as not sent. Users are provisioned one by one, so a test sees exactly the order IdPify sends.

**Errors:** an error from the app never undoes the change in IdPify. The admin page says "Saved, but a provisioning request failed" and links to the target's log; the test API answers with each target's `succeeded` and `failed` counts. The app's answer must be SCIM: a created resource without an `id`, or a list without `totalResults`, counts as failed.

**PATCH styles:** `standard` follows RFC 7644, as Entra sends with its compliance fixes on. `entra` reproduces Entra's long-standing behaviour without them: capitalised `Add`, `Replace` and `Remove`, booleans as the strings `"True"` and `"False"`, and members removed with `{"op": "Remove", "path": "members", "value": [{"value": "<id>"}]}`. A SCIM server that Entra provisions to should accept both. The manager is the exception in both styles: `standard` replaces `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager` with `{"value": id}`; `entra` sends it as Entra does, `{"op": "Add", "path": "manager", "value": [{"$ref": "<base_url>/Users/<id>", "value": "<id>"}]}`, and removes it with `{"op": "Remove", "path": "manager"}`.

**Faults:** `wrong_token` sends a bearer token that is not the configured one, and `no_token` no `Authorization` header, to check that the app refuses unauthenticated requests.

**Log:** each target keeps its last 200 requests in memory, with the trigger, method, path, status, and the request and answer bodies (1 KiB each). The target's admin page shows them newest first; the test API returns them as JSON. Restarting IdPify and `/test/reset` clear the log.

**Test API** (with `test_mode.api_key`):

| Endpoint | Does |
|---|---|
| `POST /test/users`, `PATCH /test/users/{username}`, `DELETE /test/users/{username}` | Creates, changes or deletes a user (JSON body: `username`, `password`, `email`, `name`, `groups`, `claims`, `disabled`, `admin`, `ciba_user_code` (at least 4 characters; `""` removes it); a change applies only the fields given) and provisions it. Answers `{"id", "username", "provisioning": [{"target", "succeeded", "failed"}]}`. The configured admin can't be changed or deleted (400). |
| `POST /test/provisioning/{target}/sync` | Provision now; with `{"restart": true}`, Restart provisioning. Answers `{"target", "succeeded", "failed"}`. |
| `POST /test/provisioning/{target}/users/{username}` | Provisions one user on demand. `DELETE` deprovisions the user at that app. |
| `PATCH /test/provisioning/{target}` | `{"enabled": false}` or `true` switches the target off or on; sends nothing. |
| `GET /test/provisioning/{target}/log?after=<seq>` | The log as JSON, newest first, only entries after `seq` when given. |

An unknown target is 404, a switched-off one 409.

```sh
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"username": "dave", "password": "dave-pass", "email": "dave@example.com", "groups": ["app-users"]}' \
  http://localhost:8080/test/users
# → 201 {"id": "...", "username": "dave", "provisioning": [{"target": "app", "succeeded": 5, "failed": 0}]}
#   (look up and create dave; look up, create and fill app-users)
curl -s -H "Authorization: Bearer $IDP_TEST_API_KEY" "http://localhost:8080/test/provisioning/app/log"
```

- **Outbound requests:** IdPify sends requests only below each target's `base_url`, and the app's IDs are escaped into the path. Only an administrator, the configuration file or a test API caller can set a target. The system trust store is used for https; use `http` in a test network for a self-signed app.
- **The token** is stored like client secrets, in the state file (or in memory). It is never logged, shown in the log, or shown back in the admin UI, which only says whether one is set.
