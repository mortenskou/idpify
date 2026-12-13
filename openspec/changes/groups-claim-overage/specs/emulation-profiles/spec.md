## ADDED Requirements

### Requirement: Entra groups overage at the token endpoint
With the Entra profile, an ID token from the token endpoint whose scope carries `groups` for a user with more than 200 groups SHALL leave out `groups` and SHALL carry `_claim_names` `{"groups": "src1"}` and `_claim_sources` `{"src1": {"endpoint": "https://graph.windows.net/<tenant ID>/users/<oid>/getMemberObjects"}}`, where `<oid>` is the token's `oid`. At or below 200 groups, and without the Entra profile, the full `groups` claim SHALL be sent.

#### Scenario: Token endpoint over the limit
- **GIVEN** the Entra profile with tenant ID `T` and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token has no `groups`, has `_claim_names` `{"groups":"src1"}`, and `_claim_sources.src1.endpoint` is `https://graph.windows.net/T/users/<alice's oid>/getMemberObjects`

#### Scenario: Token endpoint at the limit
- **GIVEN** the Entra profile and `alice` in 200 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token's `groups` has all 200 groups and there is no `_claim_names`

#### Scenario: Scope without groups has no pointer
- **GIVEN** the Entra profile and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid email`
- **THEN** the ID token has none of `groups`, `hasgroups`, `_claim_names` and `_claim_sources`

#### Scenario: No overage without the Entra profile
- **GIVEN** no emulation profile and `alice` in 201 groups
- **WHEN** a client redeems a code for scope `openid profile`
- **THEN** the ID token's `groups` has all 201 groups

### Requirement: Entra groups overage at the authorization endpoint
With the Entra profile, an ID token returned by the authorization endpoint (implicit or hybrid response) whose scope carries `groups` for a user with more than 5 groups SHALL leave out `groups` and SHALL carry `hasgroups` `true`, and no `_claim_names` or `_claim_sources`. At or below 5 groups the full `groups` claim SHALL be sent.

#### Scenario: Authorization endpoint over its limit
- **GIVEN** the Entra profile and `alice` in 6 groups
- **WHEN** a client gets an ID token with `response_type=id_token` for scope `openid profile`
- **THEN** the ID token has `hasgroups` `true` and no `groups`, `_claim_names` or `_claim_sources`

#### Scenario: Authorization endpoint at its limit
- **GIVEN** the Entra profile and `alice` in 5 groups
- **WHEN** a client gets an ID token with `response_type=id_token`
- **THEN** the ID token has all 5 groups and no `hasgroups`

### Requirement: Entra groups overage in SAML
With the Entra profile, a SAML assertion for a user with more than 150 groups SHALL leave out the Entra groups attribute (`http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`) and SHALL carry `http://schemas.microsoft.com/claims/groups.link` with the value `https://graph.windows.net/<tenant ID>/users/<object ID>/getMemberObjects`. At or below 150 groups the groups attribute SHALL be sent as before and there SHALL be no `groups.link`.

#### Scenario: SAML over the limit
- **GIVEN** the Entra profile with tenant ID `T` and `alice` in 151 groups
- **WHEN** `alice` signs in to a service provider
- **THEN** the signed assertion has no `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and has `http://schemas.microsoft.com/claims/groups.link` `https://graph.windows.net/T/users/<alice's object ID>/getMemberObjects`

#### Scenario: SAML at the limit
- **GIVEN** the Entra profile and `alice` in 150 groups
- **WHEN** `alice` signs in to a service provider
- **THEN** the Entra groups attribute has 150 values and there is no `groups.link`

### Requirement: Entra groups overage fault
With the Entra profile, a client with the fault `entra_groups_overage` SHALL get the overage form of the ID token's groups for every user with at least one group whenever the scope carries `groups`: the `_claim_names`/`_claim_sources` pointer from the token endpoint and every other grant, `hasgroups` from the authorization endpoint. A user without groups SHALL get neither. Like the other profile faults, it SHALL be accepted only under the Entra profile.

#### Scenario: Overage forced for a small user
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `alice` in 2 groups
- **WHEN** `web` redeems a code for scope `openid profile`
- **THEN** the ID token has no `groups` and has `_claim_names` `{"groups":"src1"}` and the Graph endpoint for `alice`

#### Scenario: Fault at the authorization endpoint
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `alice` in 1 group
- **WHEN** `web` gets an ID token with `response_type=id_token` for scope `openid profile`
- **THEN** the ID token has `hasgroups` `true` and no `groups`

#### Scenario: Fault for a user without groups
- **GIVEN** the Entra profile, client `web` with fault `entra_groups_overage` and `bob` with no groups
- **WHEN** `web` redeems a code for scope `openid profile`
- **THEN** the ID token has none of `groups`, `hasgroups`, `_claim_names` and `_claim_sources`

#### Scenario: Fault refused without the Entra profile
- **GIVEN** a configuration file without the Entra profile and a client with fault `entra_groups_overage`
- **WHEN** the server starts
- **THEN** it refuses to start with an error naming the client and the fault
