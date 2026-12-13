## ADDED Requirements

### Requirement: Clients can ask for an empty groups claim
For a client with `empty_groups` set, a user without groups SHALL get `groups` as an empty array in the ID token and in userinfo wherever scope `groups` or `profile` would carry the claim. Without the setting the claim SHALL be left out for such a user, as before.

#### Scenario: Empty groups for a client that asks
- **GIVEN** client `web` with `empty_groups` set and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid profile` and calls userinfo with the access token
- **THEN** the ID token and the userinfo answer both have `groups` `[]`

#### Scenario: No groups claim by default
- **GIVEN** client `web` without `empty_groups` and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid profile`
- **THEN** the ID token has no `groups`

#### Scenario: Empty groups needs the scope
- **GIVEN** client `web` with `empty_groups` set and `bob` with no groups
- **WHEN** `web` gets tokens for `bob` with scope `openid email`
- **THEN** the ID token has no `groups`

#### Scenario: Empty groups setting is validated
- **GIVEN** a configuration file whose client has `empty_groups` set to the string `"yes"`
- **WHEN** the server starts
- **THEN** it refuses to start with an error naming the client's `empty_groups`
