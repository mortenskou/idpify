# Proposal

## Why

Apps that sign users in with Entra ID must handle the case where a user is in too many groups: Entra then leaves the `groups` claim out and sends a pointer to Microsoft Graph instead (`_claim_names` and `_claim_sources` in JWTs, `hasgroups` in tokens from the authorization endpoint, a `groups.link` attribute in SAML). Apps that read only `groups` silently treat such users as having no groups, which is a common real-world authorization bug. IdPify's Entra profile always sends the full list, so this case cannot be tested today.

Separately, some providers and configurations send an empty `"groups": []` for a user without groups where IdPify leaves the claim out. Apps should handle both forms, and today only one can be tested.

## What Changes

- **Entra groups overage**, under the Entra profile, as Entra does it:
  - An ID token from the token endpoint for a user with more than 200 groups has no `groups`, and has `_claim_names` `{"groups": "src1"}` and `_claim_sources` `{"src1": {"endpoint": "https://graph.windows.net/{tenant}/users/{oid}/getMemberObjects"}}`.
  - An ID token returned by the authorization endpoint (implicit and hybrid responses) for a user with more than 5 groups has no `groups` and has `"hasgroups": true`.
  - A SAML assertion for a user with more than 150 groups has no Entra groups attribute and has `http://schemas.microsoft.com/claims/groups.link` with the same Graph URL.
- **A new Entra profile client fault, `entra_groups_overage`,** that gives the overage form for any user with at least one group, so a test does not need a user with 201 groups. It follows the rules of the other profile faults (offered only under the Entra profile, accepted in the file only with it).
- **A new client setting, `empty_groups`,** under every profile: when the scope would carry `groups` and the user has none, the ID token and userinfo carry `"groups": []` instead of leaving the claim out. In `config.json` (`clients[].empty_groups`) and on the admin client form.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `emulation-profiles`: Entra's groups overage in ID tokens and SAML assertions, and the `entra_groups_overage` fault.
- `oidc`: a new requirement for the `empty_groups` client setting; the existing claim rules are unchanged.

## Impact

- **config.json:** a new optional client key `empty_groups` (boolean, default false) and a new accepted `fault` value `entra_groups_overage` (only with the Entra profile). Existing files load unchanged.
- **Stored JSON:** the client record gains an optional `empty_groups`; older stores load unchanged.
- **Endpoints and cookies:** none change. Token and assertion contents change only for Entra users over the limits, for clients with the new fault, or for clients with `empty_groups`.
- **Behaviour change for existing Entra setups:** a user with more than 200 groups (5 at the authorization endpoint, 150 in SAML) no longer gets the group list in tokens, as in Entra. This mirrors the real provider and is a fix within 1.x.
- **Security-relevant surface:** token and assertion claims. The overage pointer names a fixed Microsoft host built from the tenant ID and the object ID; IdPify never fetches it and does not serve it. SAML assertions stay signed over the changed attributes, so the existing signing and cross-check apply.
- **Out of scope:** group object IDs instead of names (Entra sends GUIDs by default; IdPify keeps sending group names); `groups` in access tokens (IdPify's access tokens carry no user claims); userinfo under the Entra profile (Entra's userinfo has no groups; IdPify's keeps its current behaviour); an overage fault for SAML service providers (SAML is covered by the real 150-group limit); answering the Graph URL.
