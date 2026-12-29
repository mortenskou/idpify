# provisioning Specification

## Purpose
Pushing users and groups to apps' SCIM 2.0 servers, and the admin pages for provisioning targets.

## Requirements

### Requirement: Provisioning targets are configured
The configuration SHALL accept a top-level `provisioning` list of targets with `id`, `name`, `enabled` (`true` when left out), `base_url`, `token`, `scope_groups`, `provision_groups`, `deprovision` (`disable` default, or `delete`), `patch_style` (`standard` default, or `entra`) and `fault`. `id` MUST be unique and non-blank; `base_url` MUST be absolute `http` or `https` without query, fragment or user info. Otherwise loading fails naming the field.

#### Scenario: Target from the configuration
- **GIVEN** a target `app` with `base_url` `http://app.test/scim/v2` and `token` `${SCIM_TOKEN}`, with `SCIM_TOKEN` set to `s3cret`
- **WHEN** the server starts and a user is provisioned to `app`
- **THEN** the request goes to `http://app.test/scim/v2/Users` with `Authorization: Bearer s3cret`

#### Scenario: Invalid target (provisioning)
- **WHEN** a target has a blank or duplicate `id`, a `base_url` of `/scim`, `ftp://app.test/scim`, `http://app.test/scim?x=1` or `http://u:p@app.test/scim`, a `deprovision` of `remove`, a `patch_style` of `okta`, a `fault` of `slow` or an unknown field
- **THEN** loading fails with a message naming the field

### Requirement: A target can be switched off
A target with `enabled` `false` MUST NOT receive any request: user and group changes, full syncs and on-demand provisioning send nothing to it, and nothing is recorded for it. Its recorded app-side IDs SHALL be kept. Switching it on SHALL send nothing by itself; the next full sync, or the next change of a user, reconciles what changed while it was off.

#### Scenario: Changes while switched off
- **GIVEN** target `app` with `enabled` `false` and user `alice` provisioned to it earlier
- **WHEN** `alice` is changed and user `carol` is created
- **THEN** the app receives no request

#### Scenario: Switched on again
- **GIVEN** the same target after those changes
- **WHEN** `enabled` is set to `true` and the target is fully synchronised
- **THEN** `alice` is patched with the changes and `carol` is created

#### Scenario: Sync of a switched-off target
- **WHEN** a full sync or on-demand provisioning is started for a switched-off target from the admin UI or the test API
- **THEN** it is refused with a message that the target is switched off (409 through the test API), and the app receives no request

### Requirement: Targets are seeded like clients
A configured target SHALL be created in the store at start when no target has its `id`, and left as it is otherwise, unless `seed_mode` is `overwrite`, in which case it SHALL be set to the configured values. Recorded app-side IDs of an existing target MUST be kept in both modes.

#### Scenario: Edits in the UI survive a restart
- **GIVEN** target `app` from the configuration whose base URL an administrator changed in the UI
- **WHEN** the server restarts with the default seed mode
- **THEN** the target has the URL set in the UI

#### Scenario: Overwrite mode
- **GIVEN** the same target, a user already provisioned to it, and `seed_mode` `overwrite`
- **WHEN** the server restarts
- **THEN** the target has the configured URL and the user's recorded app-side ID is unchanged

### Requirement: Users are looked up before they are created
To provision an in-scope, enabled user that has no recorded app-side ID, the system SHALL first send `GET {base}/Users?filter=userName eq "<userName>"`. With no result it SHALL `POST {base}/Users` with the user resource; with a result it SHALL adopt that resource's `id` and send a `PATCH` replacing every mapped attribute. The `id` from the answer SHALL be recorded in the store for the target.

#### Scenario: New user
- **GIVEN** target `app` and an app whose filter finds nothing
- **WHEN** an administrator creates user `alice`
- **THEN** the app receives `GET /Users?filter=userName eq "alice"` then `POST /Users`, and the `id` it returned is recorded for `alice`

#### Scenario: User already in the app
- **GIVEN** an app whose filter for `alice` returns a user with `id` `42`
- **WHEN** `alice` is provisioned
- **THEN** no `POST` is sent, `PATCH /Users/42` replaces every mapped attribute, and `42` is recorded

#### Scenario: Conflict on create
- **GIVEN** an app whose filter finds nothing the first time, answers `POST /Users` with 409, and finds `id` `42` the second time
- **WHEN** `alice` is provisioned
- **THEN** the app receives a second lookup and `PATCH /Users/42`, and `42` is recorded

#### Scenario: Create refused
- **GIVEN** an app that answers `POST /Users` with 400 and a SCIM error body
- **WHEN** an administrator creates `alice`
- **THEN** `alice` exists in IdPify, no ID is recorded, and the log has the 400 with the start of the error body

#### Scenario: Malformed lookup answer
- **GIVEN** an app that answers the lookup with 200 and a body that is not a SCIM list response
- **WHEN** `alice` is provisioned
- **THEN** no `POST` is sent and the failure is logged

### Requirement: Users are mapped to SCIM resources like Entra does
A user SHALL be sent with schemas `urn:ietf:params:scim:schemas:core:2.0:User` and the enterprise extension, `userName`, `active`, `displayName` and `name.formatted` (the name), `name.givenName`/`name.familyName` (claims `given_name`/`family_name`), `title` (claim `job_title`), one work primary email, `externalId` (as the target's external ID setting says), and enterprise attributes from same-named claims. Empty values MUST be left out.

#### Scenario: User resource
- **GIVEN** user `alice` with name `Alice Smith`, email `alice@example.com` and claims `given_name` `Alice`, `job_title` `Engineer`, `department` `R&D` and `employeeNumber` `7`
- **WHEN** `alice` is created in the app
- **THEN** the `POST` body has `userName` `alice`, `active` `true`, `displayName` `Alice Smith`, `name` with `formatted`, `givenName` `Alice` and no `familyName`, `title` `Engineer`, `emails` `[{"value":"alice@example.com","type":"work","primary":true}]`, `externalId` `alice`, and the enterprise extension with `department` `R&D` and `employeeNumber` `7`

#### Scenario: Entra mode external ID
- **GIVEN** Entra mode with a tenant ID and a target with external ID setting `object_id`
- **WHEN** `alice` is created in the app
- **THEN** `externalId` equals the `oid` claim in her tokens

#### Scenario: Claims that are not strings
- **GIVEN** `alice` has claim `department` set to the number `5` and claim `job_title` set to `true`
- **WHEN** `alice` is created in the app
- **THEN** the enterprise extension has no `department`, there is no `title`, and the user is still created

#### Scenario: Title changed
- **GIVEN** provisioned user `alice` with claim `job_title` `Engineer`
- **WHEN** an administrator changes the claim to `Lead`
- **THEN** the app receives one `PATCH` that replaces `title` with `Lead` and nothing else

### Requirement: Changes send only what differs
After a change to a provisioned user the system SHALL send one `PATCH {base}/Users/{id}` holding operations only for mapped attributes whose value differs from what it last sent, a `remove` for a value that became empty, and nothing when nothing mapped differs. A 404 answer MUST make it forget the recorded ID and provision the user again from the lookup.

#### Scenario: Profile changed
- **GIVEN** provisioned user `alice`
- **WHEN** an administrator changes her name and leaves the rest
- **THEN** the app receives one `PATCH` that replaces `displayName` and `name.formatted` and nothing else

#### Scenario: Unmapped change
- **GIVEN** provisioned user `alice`
- **WHEN** an administrator requires MFA for her, or she changes her password
- **THEN** the app receives no request

#### Scenario: Renamed
- **GIVEN** provisioned user `alice` with recorded ID `42`
- **WHEN** an administrator renames her to `alice2`
- **THEN** the app receives `PATCH /Users/42` replacing `userName` with `alice2` and no lookup

#### Scenario: Email cleared
- **WHEN** an administrator clears a provisioned user's email
- **THEN** the `PATCH` has a `remove` operation with path `emails[type eq "work"]`

#### Scenario: Gone from the app
- **GIVEN** provisioned user `alice` whose ID the app answers with 404
- **WHEN** her name is changed
- **THEN** the app receives the `PATCH`, then a lookup and a `POST`, and the new ID is recorded

### Requirement: Disabled and removed users are deprovisioned
Disabling a provisioned user SHALL send `active: false` and enabling sends `active: true`. A provisioned user that is deleted or leaves the scope SHALL be sent `active: false` with `deprovision` `disable`, or `DELETE {base}/Users/{id}` with `delete`, which also forgets the ID. A disabled user without a recorded ID MUST NOT be created.

#### Scenario: Disabled and enabled
- **GIVEN** provisioned user `alice`
- **WHEN** an administrator disables her, then enables her
- **THEN** the app receives a `PATCH` replacing `active` with `false`, then one replacing it with `true`

#### Scenario: Deleted with disable
- **GIVEN** a target with `deprovision` `disable` and provisioned user `alice`
- **WHEN** an administrator deletes `alice`
- **THEN** the app receives a `PATCH` replacing `active` with `false` and no `DELETE`

#### Scenario: Deleted with delete
- **GIVEN** a target with `deprovision` `delete` and provisioned user `alice` with ID `42`
- **WHEN** an administrator deletes `alice`
- **THEN** the app receives `DELETE /Users/42` and no ID is recorded for her any more

#### Scenario: Already gone
- **GIVEN** a target with `deprovision` `delete` and an app that answers the `DELETE` with 404
- **WHEN** a provisioned user is deleted
- **THEN** the log records the request as successful and the ID is forgotten

#### Scenario: Disabled user never created
- **GIVEN** disabled user `bob` who was never provisioned
- **WHEN** the target is fully synchronised
- **THEN** the app receives no request about `bob`

### Requirement: Scope is all users or members of chosen groups
A target with an empty `scope_groups` SHALL provision every user. A target with `scope_groups` SHALL provision only users who are in at least one of those groups, and a provisioned user who leaves all of them SHALL be deprovisioned.

#### Scenario: User out of scope
- **GIVEN** a target with `scope_groups` `["app-users"]` and user `carol` in no group
- **WHEN** an administrator creates `carol`
- **THEN** the app receives no request

#### Scenario: User enters and leaves scope
- **GIVEN** the same target
- **WHEN** an administrator adds `carol` to `app-users`, then removes her from it
- **THEN** the app receives a lookup and `POST` for `carol`, then a `PATCH` replacing `active` with `false`

### Requirement: Groups and memberships are provisioned when enabled
With `provision_groups`, every group of an in-scope user (only the `scope_groups` when set) SHALL be looked up with `GET {base}/Groups?filter=displayName eq "<name>"&excludedAttributes=members` and created with `displayName` and `externalId` set to the name, then members added and removed with `PATCH`. Without it, no `/Groups` request MUST be sent. A group is deleted only when it is gone (see "Gone groups are deleted").

#### Scenario: Group created with its member
- **GIVEN** a target with `provision_groups` and an app that has no group `admins`
- **WHEN** an administrator creates `alice` in group `admins`
- **THEN** the app receives the user requests, then a group lookup, `POST /Groups` with `displayName` `admins` and no members, then a `PATCH` adding `alice`'s app-side ID to `members`

#### Scenario: Member removed
- **GIVEN** provisioned users `alice` and `bob` in provisioned group `admins`
- **WHEN** an administrator removes `alice` from `admins`
- **THEN** the app receives a `PATCH` on that group removing her app-side ID, and the group is not deleted

#### Scenario: Groups off
- **GIVEN** a target without `provision_groups`
- **WHEN** a user in group `admins` is created
- **THEN** the app receives no request under `/Groups`

### Requirement: PATCH requests follow the chosen style
With `patch_style` `standard`, operations SHALL follow RFC 7644: lower-case `op` names, one operation per attribute path, JSON booleans, and a member removed with path `members[value eq "<id>"]`. With `entra` they SHALL use the shapes Entra sends without its SCIM compliance flag (Microsoft's "Known issues with SCIM 2.0 protocol compliance"): capitalised `op` names, booleans as the strings `"True"` and `"False"`, and members removed with path `members` and a value list.

#### Scenario: Standard style
- **GIVEN** a target with `patch_style` `standard` and provisioned user `alice` in group `admins`
- **WHEN** `alice` is disabled and then removed from `admins`
- **THEN** the user `PATCH` has `{"op":"replace","path":"active","value":false}` and the group `PATCH` has `{"op":"remove","path":"members[value eq \"<id>\"]"}`

#### Scenario: Entra style
- **GIVEN** a target with `patch_style` `entra` and the same user
- **WHEN** `alice` is renamed to `alice2` and disabled, and then removed from `admins`
- **THEN** the user `PATCH` has `{"op":"Replace","path":"userName","value":"alice2"}` and `{"op":"Replace","path":"active","value":"False"}`, and the group `PATCH` has `{"op":"Remove","path":"members","value":[{"value":"<id>"}]}`

### Requirement: Delivery is immediate, bounded and reported
Requests for a change SHALL be sent, in order and for each target in turn, before the request that caused it is answered, serialised per target, unless the target is in quarantine. Each MUST time out after 5 seconds, follow no redirect and not be retried on its own; only a target's cycles and quarantine retries send again. A failure leaves the change in IdPify saved. A 2xx answer counts as success, anything else as failure.

#### Scenario: Done when the page returns
- **GIVEN** target `app`
- **WHEN** an administrator creates `alice` and the redirect arrives
- **THEN** the app has already received the `POST`

#### Scenario: Slow app
- **GIVEN** an app that does not answer within the timeout (shortened in the test)
- **WHEN** an administrator saves a user
- **THEN** the save is redirected with `msg=saved-provisioning-failed`, the change is saved, and the log records a timeout

#### Scenario: Redirect not followed
- **GIVEN** an app that answers `POST /Users` with 307 to another URL
- **WHEN** a user is provisioned
- **THEN** the other URL receives nothing and the log records the 307 as a failure

### Requirement: Requests stay under the base URL and carry the token
Every request SHALL go to a path under the target's base URL, with app-side IDs path-escaped, `Content-Type` and `Accept` `application/scim+json`, and `Authorization: Bearer <token>` when a token is set. The token MUST NOT appear in the log, the server log or any page.

#### Scenario: Hostile ID
- **GIVEN** an app that answers `POST /Users` with `id` `../../admin?x=1`
- **WHEN** that user is later changed
- **THEN** the `PATCH` goes to `{base}/Users/..%2F..%2Fadmin%3Fx=1`, under the base URL

#### Scenario: Missing ID
- **GIVEN** an app that answers `POST /Users` with 201 and no `id`
- **WHEN** a user is provisioned
- **THEN** nothing is recorded and the log records a failure saying the answer had no `id`

#### Scenario: Token kept secret
- **GIVEN** a target with token `s3cret`
- **WHEN** users are provisioned and the admin target page and the log are read
- **THEN** neither the pages, the log entries nor the server log contain `s3cret`

### Requirement: Provisioning faults break authentication on purpose
A target's `fault` `wrong_token` SHALL send a bearer token different from the configured one, and `no_token` SHALL send no `Authorization` header, so the app's refusal can be tested. Without a fault the configured token MUST be sent.

#### Scenario: Wrong token
- **GIVEN** a target with token `s3cret` and fault `wrong_token`, and an app that answers 401 to any other token
- **WHEN** a user is provisioned
- **THEN** the app receives a bearer token that is not `s3cret`, and the log records the 401

#### Scenario: No token
- **GIVEN** a target with fault `no_token`
- **WHEN** a user is provisioned
- **THEN** the request has no `Authorization` header

### Requirement: Full and on-demand provisioning
A full sync SHALL reconcile every user and group of the target and send nothing for what is already as last sent. Restart SHALL first forget the target's recorded IDs and sent values. On-demand provisioning SHALL reconcile one user and that user's groups only.

#### Scenario: Initial sync
- **GIVEN** users configured before the target existed and an empty app
- **WHEN** the target is fully synchronised
- **THEN** every in-scope enabled user is created, and a second full sync sends no request

#### Scenario: Restart
- **GIVEN** a fully synchronised target
- **WHEN** provisioning is restarted
- **THEN** every in-scope user is looked up again and patched, and no user is created twice

#### Scenario: On demand
- **GIVEN** users `alice` and `bob`, neither provisioned
- **WHEN** `alice` is provisioned on demand
- **THEN** the app receives requests about `alice` only

### Requirement: One user can be deprovisioned on demand
On-demand deprovisioning SHALL deprovision one user at the app as the target's `deprovision` setting says, and forget the recorded ID after a delete. The user MUST stay as it is in IdPify; the next change of that user, full sync or on-demand provisioning reconciles the user again.

#### Scenario: Deprovisioned on demand
- **GIVEN** `alice` and `bob` provisioned to target `app` with `deprovision` `disable`
- **WHEN** `alice` is deprovisioned on demand
- **THEN** the app receives one `PATCH` setting `active` to `false` for `alice` and nothing about `bob`, and `alice` is still enabled in IdPify

#### Scenario: Deprovisioned on demand with delete
- **GIVEN** `alice` provisioned to a target with `deprovision` `delete`
- **WHEN** `alice` is deprovisioned on demand and then provisioned on demand
- **THEN** the app first receives a `DELETE` of `alice`'s resource, then a lookup and a `POST` creating her again

### Requirement: Every request is logged
For each target the system SHALL keep its last 200 requests, newest first, with time, trigger, method, path, request body, status, the first 1 KiB of the response body and any error. The log is kept in memory only.

#### Scenario: Log entry
- **WHEN** `alice` is created in the app
- **THEN** the target's log has entries for the lookup and the `POST`, the `POST` entry with trigger `user created`, the JSON body sent, status 201 and the start of the answer

#### Scenario: Log is capped
- **WHEN** 250 requests are sent to one target
- **THEN** its log holds the 200 newest

### Requirement: Start, reset and target deletion send nothing
Seeding at start and `/test/reset` MUST NOT send any request. Reset SHALL forget all recorded IDs and clear the logs. Deleting a target SHALL forget its recorded IDs in the same save and send nothing.

#### Scenario: Start sends nothing
- **GIVEN** configured users and a target
- **WHEN** the server starts
- **THEN** the app receives no request

#### Scenario: Reset
- **GIVEN** the test API on and provisioned users
- **WHEN** the test API resets
- **THEN** the app receives no request, the log is empty, no ID is recorded, and a following full sync looks every user up before creating it

#### Scenario: Target deleted (provisioning)
- **GIVEN** a target with provisioned users
- **WHEN** an administrator deletes the target
- **THEN** the app receives no request and the store holds no recorded IDs for it

### Requirement: Administrators manage provisioning targets
An administrator SHALL be able to list, create, edit and delete provisioning targets with every setting the configuration has, under `/admin/provisioning`. The same rules as in the configuration apply; an invalid form SHALL be shown again with status 400 and nothing saved. An unknown target MUST give 404.

#### Scenario: Target created
- **WHEN** an administrator submits a new target `app` with base URL `http://app.test/scim/v2`, a token and `provision_groups` on
- **THEN** the browser is redirected to the target's page with `msg=created`, and the target is listed on `/admin/provisioning`

#### Scenario: Invalid target (admin)
- **WHEN** an administrator submits a target with base URL `ftp://app.test/scim` or an ID that is taken
- **THEN** the response is 400 naming the problem and nothing is saved

#### Scenario: Switched off in the UI
- **WHEN** an administrator clears "Enabled" on target `app` and saves
- **THEN** the target is listed with a "Switched off" badge and a later change of a user sends nothing to it

#### Scenario: Unknown target
- **WHEN** an administrator opens `/admin/provisioning/nope`
- **THEN** the response is 404

#### Scenario: Missing CSRF token
- **WHEN** an administrator's browser posts a target form without the CSRF token
- **THEN** the response is 403 and nothing is saved

### Requirement: The token is never shown
The target form SHALL show only whether a token is set. Saving with the token field empty SHALL keep the stored token, and a "Remove token" checkbox SHALL clear it.

#### Scenario: Token kept
- **GIVEN** target `app` with token `s3cret`
- **WHEN** an administrator opens its page and saves it with the token field empty
- **THEN** the page does not contain `s3cret`, says a token is set, and the next request to the app still carries `s3cret`

#### Scenario: Token removed
- **WHEN** an administrator saves the target with "Remove token" checked
- **THEN** the next request to the app has no `Authorization` header

### Requirement: Deleting a target asks for confirmation
The delete button SHALL open the confirmation dialog, naming that the app keeps its provisioned users. After deleting, the browser SHALL be redirected to `/admin/provisioning?msg=deleted`.

#### Scenario: Target deleted (admin)
- **WHEN** an administrator deletes target `app` and confirms
- **THEN** the browser is redirected to `/admin/provisioning?msg=deleted` and `app` is no longer listed

#### Scenario: Unknown target deleted
- **WHEN** an administrator posts a delete for a target that does not exist
- **THEN** the response is 404

### Requirement: Provisioning can be started from the target page
The target page SHALL offer "Provision now" (full sync), "Restart provisioning" (with confirmation), "Provision on demand" and "Deprovision on demand" (with confirmation) for a username, and an "Enabled" switch in the target form. Each SHALL run before the redirect and report how many requests succeeded and failed. An unknown username MUST be reported without sending anything.

#### Scenario: Provision now
- **GIVEN** target `app` and two users not yet provisioned
- **WHEN** an administrator clicks "Provision now"
- **THEN** both users are in the app when the redirect arrives, and the page says how many requests succeeded and that none failed

#### Scenario: Provision on demand for an unknown user
- **WHEN** an administrator provisions `nobody` on demand
- **THEN** the page says there is no such user and the app receives no request

#### Scenario: Action without CSRF token
- **WHEN** an administrator's browser posts "Provision now" without the CSRF token
- **THEN** the response is 403 and the app receives no request

### Requirement: The target page shows the provisioning log
The target page SHALL list the target's log, newest first, with time, trigger, method, path, status as a badge (success or danger), and the request body and the start of the response body on demand.

#### Scenario: Log shown
- **GIVEN** a user provisioned to `app` and an app that refused one request with 400
- **WHEN** an administrator opens the target page
- **THEN** the log lists the requests with their method, path and status, and the refused one is marked as failed with the start of the app's answer

#### Scenario: Empty log
- **WHEN** an administrator opens a target nothing was sent to
- **THEN** the page says nothing has been sent yet

### Requirement: User changes report provisioning failures
When an administrator creates, saves or deletes a user and a provisioning request for it fails, the redirect SHALL carry a message saying the change was saved and naming the targets that failed, instead of the plain success message.

#### Scenario: Save with a failing target
- **GIVEN** target `app` whose SCIM server answers 500
- **WHEN** an administrator saves a user
- **THEN** the browser is redirected with `msg=saved-provisioning-failed` and the page names `app` and links to its log

#### Scenario: Save with working targets
- **GIVEN** target `app` whose SCIM server accepts every request
- **WHEN** an administrator saves a user
- **THEN** the browser is redirected with `msg=saved` as before

### Requirement: External ID is the mail nickname by default
A target's external ID setting SHALL be `mail_nickname` (the default) or `object_id`. With `mail_nickname`, `externalId` SHALL be the user's `mail_nickname` claim when it is a non-empty string, else the username up to its first `@`. With `object_id` it SHALL be the user ID, or the Entra object ID under the Entra profile. Any other value MUST be refused, at start and on the admin form.

#### Scenario: Nickname from the username
- **GIVEN** a target without an external ID setting and user `alice@example.com` without a `mail_nickname` claim
- **WHEN** she is created in the app
- **THEN** `externalId` is `alice`

#### Scenario: Nickname from the claim
- **GIVEN** a target without an external ID setting and user `alice` with claim `mail_nickname` `asmith`
- **WHEN** she is created in the app
- **THEN** `externalId` is `asmith`

#### Scenario: Object ID setting
- **GIVEN** no emulation profile and a target with external ID setting `object_id`
- **WHEN** `alice` with ID `u-1` is created in the app
- **THEN** `externalId` is `u-1`

#### Scenario: Setting changed on a provisioned user
- **GIVEN** `alice` provisioned with external ID setting `object_id`
- **WHEN** the setting is changed to `mail_nickname` and `alice` is provisioned on demand
- **THEN** the app receives one `PATCH` that replaces `externalId` with `alice`

#### Scenario: Unknown external ID setting
- **GIVEN** a configuration file whose target has `external_id` `upn`
- **WHEN** the server starts
- **THEN** it refuses to start with an error naming the target's `external_id` and the accepted values

#### Scenario: Unknown setting on the admin form
- **WHEN** an administrator saves a target with external ID `upn`
- **THEN** the answer is 400, the form names the problem and the stored target is unchanged

### Requirement: The manager is sent once provisioned
A user whose `manager` claim names the username of another user SHALL be sent with the enterprise `manager` `{"value": <that user's ID in the app>}` once that user is provisioned to the same target, and without it before. When the manager is created at the app, users who name them and are provisioned SHALL get a PATCH adding it; when the manager is removed from the app or the claim changes, it SHALL be replaced or removed.

#### Scenario: Manager already provisioned
- **GIVEN** `bob` provisioned with app ID `b-1`, and `alice` with claim `manager` `bob`
- **WHEN** `alice` is created in the app
- **THEN** the `POST` body's enterprise extension has `manager` `{"value":"b-1"}`

#### Scenario: Manager provisioned later
- **GIVEN** `alice` with claim `manager` `bob` created in the app while `bob` is out of the target's scope
- **WHEN** `bob` joins the scope and is created in the app with ID `b-1`
- **THEN** `alice`'s `POST` had no `manager`, and the app then receives a `PATCH` for `alice` that sets `manager` to `{"value":"b-1"}` with path `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager`

#### Scenario: Manager in the Entra PATCH style
- **GIVEN** a target with the `entra` PATCH style, base URL `B`, and provisioned `alice` with claim `manager` `bob` and no manager sent
- **WHEN** `bob` is created in the app with ID `b-1`
- **THEN** `alice`'s `PATCH` has the operation `{"op":"Add","path":"manager","value":[{"$ref":"B/Users/b-1","value":"b-1"}]}`

#### Scenario: Manager removed from the app
- **GIVEN** provisioned `alice` whose `manager` `bob` was sent, and a target that deletes deprovisioned users
- **WHEN** `bob` is deleted
- **THEN** the app receives a `PATCH` for `alice` that removes `manager`

#### Scenario: Manager claim names nobody
- **GIVEN** `alice` with claim `manager` `nobody`, a username no user has
- **WHEN** `alice` is created in the app
- **THEN** the `POST` body has no `manager` and the user is created

#### Scenario: Manager claim cleared
- **GIVEN** provisioned `alice` whose `manager` `bob` was sent
- **WHEN** an administrator removes her `manager` claim
- **THEN** the app receives one `PATCH` that removes `manager`

### Requirement: Targets can run scheduled cycles
A target with `cycle_interval` (1 minute to 24 hours) SHALL run a full sync on its own each interval after the last full sync, or after start or the setting's change, logged with trigger `cycle`. Without the setting, or switched off, a target MUST NOT run cycles. Cycles SHALL follow the server clock, and `POST /test/clock` SHALL run every cycle that became due before it answers.

#### Scenario: Cycle after the interval
- **GIVEN** target `app` with `cycle_interval` `40m` and user `alice` configured but not yet in the app
- **WHEN** the test clock is moved forward 40 minutes
- **THEN** `alice` is in the app when the clock answer arrives, and the requests are logged with trigger `cycle`

#### Scenario: No cycle before the interval
- **GIVEN** the same target
- **WHEN** the test clock is moved forward 39 minutes
- **THEN** the app receives no request

#### Scenario: Target without a cycle interval
- **GIVEN** target `app` without `cycle_interval`
- **WHEN** the test clock is moved forward 24 hours
- **THEN** the app receives no request

#### Scenario: Switched-off target runs no cycles
- **GIVEN** target `app` with `cycle_interval` `40m`, switched off
- **WHEN** the test clock is moved forward 40 minutes
- **THEN** the app receives no request

#### Scenario: Invalid cycle interval
- **WHEN** the configuration gives a target `cycle_interval` `30s`, `25h` or `soon`, or an administrator saves one in the target form
- **THEN** the server does not start and names `cycle_interval`, or the form answers 400 naming it and saves nothing

### Requirement: Failing syncs put a target in quarantine
A full sync of a target with a cycle interval SHALL put it in quarantine when the app answers any request with 401 (reason `EncounteredQuarantineException`) or more than 40% of its requests fail (reason `EncounteredEscrowProportionThreshold`), as Entra ID does. A sync that sends nothing, or a target without a cycle interval, MUST NOT be quarantined. Quarantine is kept in memory.

#### Scenario: Credentials refused
- **GIVEN** target `app` with `cycle_interval` `40m` whose SCIM server answers 401
- **WHEN** a cycle runs
- **THEN** the target is in quarantine with reason `EncounteredQuarantineException`, and no regular cycle runs 40 minutes later

#### Scenario: Most requests fail
- **GIVEN** target `app` with `cycle_interval` `40m` and a SCIM server that answers 500 to every `POST`
- **WHEN** a cycle creates two users
- **THEN** the target is in quarantine with reason `EncounteredEscrowProportionThreshold`

#### Scenario: Few requests fail
- **GIVEN** target `app` with `cycle_interval` `40m`, ten users to create, and a SCIM server that answers 500 to one `POST`
- **WHEN** a cycle runs
- **THEN** the target is not in quarantine and the next cycle runs 40 minutes later

#### Scenario: No quarantine without cycles
- **GIVEN** target `app` without `cycle_interval` whose SCIM server answers 401
- **WHEN** an administrator clicks "Provision now"
- **THEN** the target is not in quarantine and the next user change is sent to it

### Requirement: Quarantine retries on Entra's schedule
A quarantined target SHALL run no regular cycle; a retry, a full sync logged with trigger `retry`, SHALL run 6, 12 and 24 hours after the first failing sync and every 24 hours after that. A retry or full sync that does not fail, or Restart provisioning, SHALL end the quarantine; 28 days after the first failure the target SHALL be switched off. A restart of the server or `/test/reset` ends it too.

#### Scenario: Retry times
- **GIVEN** target `app` put in quarantine at time T by a failing cycle
- **WHEN** the test clock moves to T+5h59m, T+6h, T+12h, T+24h and T+48h
- **THEN** no request is sent at T+5h59m, and one full sync with trigger `retry` runs at each of the other times

#### Scenario: Successful retry ends quarantine
- **GIVEN** target `app` in quarantine whose SCIM server works again
- **WHEN** the next retry runs
- **THEN** the target is no longer in quarantine and regular cycles run again one interval later

#### Scenario: Switched off after 28 days
- **GIVEN** target `app` in quarantine since time T and still failing
- **WHEN** the test clock moves to T+28 days
- **THEN** the target is switched off, listed as "Switched off", and receives no further request

#### Scenario: Restart ends quarantine
- **GIVEN** target `app` in quarantine whose SCIM server works again
- **WHEN** an administrator clicks "Restart provisioning"
- **THEN** the target is no longer in quarantine and every user is looked up again

#### Scenario: Failed retry keeps the schedule
- **GIVEN** target `app` in quarantine since time T and still failing
- **WHEN** the retry at T+6h fails
- **THEN** the target stays in quarantine since T and the next retry runs at T+12h

### Requirement: Changes are held back during quarantine
While a target is in quarantine, a user change MUST NOT be sent to it: the next successful retry or sync catches up. The admin redirect SHALL carry `msg=saved-provisioning-held` naming the target, and the test API SHALL answer `"held": true` for it. Provisioning and deprovisioning on demand SHALL still be sent.

#### Scenario: Change held back
- **GIVEN** target `app` in quarantine
- **WHEN** an administrator saves user `alice`, and the test API creates user `bob`
- **THEN** the app receives no request, the admin redirect carries `msg=saved-provisioning-held` and the page names `app`, and the test API answer has `{"target": "app", "held": true}`

#### Scenario: On demand during quarantine
- **GIVEN** target `app` in quarantine
- **WHEN** `alice` is provisioned on demand
- **THEN** the app receives the requests about `alice`

### Requirement: Gone groups are deleted
With `provision_groups`, a recorded group that no IdPify user has, or that is out of the target's scope, SHALL be deleted at the app with `DELETE {base}/Groups/{id}` and its record dropped, at a user change and at a full sync; a 404 counts as deleted. A failed delete MUST keep the record, so a later sync tries again. Without `provision_groups` no group is deleted.

#### Scenario: Last member leaves
- **GIVEN** provisioned group `admins` whose only member is `alice`
- **WHEN** an administrator removes `alice` from `admins`
- **THEN** the app receives `DELETE /Groups/<id>` for `admins` and the group's record is gone

#### Scenario: Group out of scope
- **GIVEN** provisioned group `admins` and a target whose `scope_groups` is then changed to `staff`
- **WHEN** the target is fully synchronised
- **THEN** the app receives `DELETE /Groups/<id>` for `admins`

#### Scenario: Group already gone at the app
- **GIVEN** provisioned group `admins` that the app no longer has
- **WHEN** its last member leaves it
- **THEN** the app answers the `DELETE` with 404 and the group's record is gone

#### Scenario: Delete refused
- **GIVEN** provisioned group `admins` and an app that answers its `DELETE` with 500
- **WHEN** its last member leaves it
- **THEN** the group's record is kept and the next full sync sends the `DELETE` again

### Requirement: Provisioning status is shown
The target page SHALL show the cycle interval and the next cycle, and for a quarantined target an alert with the time it started, the reason and the next retry; the targets list SHALL mark it "Quarantined". `GET /test/provisioning/{target}` SHALL answer with `enabled`, `cycle_interval`, `next_cycle` and `quarantine` (`since`, `reason`, `next_retry`, or null); an unknown target MUST give 404.

#### Scenario: Status of a quarantined target
- **GIVEN** target `app` in quarantine with reason `EncounteredQuarantineException`
- **WHEN** an administrator opens `/admin/provisioning` and the target page, and the test API asks `GET /test/provisioning/app`
- **THEN** the list marks `app` "Quarantined", the page shows the reason and the next retry, and the answer has `quarantine.reason` `EncounteredQuarantineException` and `quarantine.next_retry` six hours after `quarantine.since`

#### Scenario: Status of an unknown target
- **WHEN** the test API asks `GET /test/provisioning/nope`
- **THEN** the answer is 404
