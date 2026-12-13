## MODIFIED Requirements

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

## ADDED Requirements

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
