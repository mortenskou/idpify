# Design

## Context

The `groups` claim comes from the user's group names: `standardClaims` adds it to the ID token (`buildTokens`) and to userinfo when the scope has `groups` or `profile` and the user has groups. IdPify's access tokens carry no user claims, so the ID token and userinfo are the only places. Under the Entra profile, the `claims` hook (`entraClaims`) adds `oid`, `tid` and `ver`, and `entraSAMLAttrs` adds Entra's attribute URIs, including the groups attribute. Profile faults are listed in `config.ProfileFaults` and offered through the profile's `faults` option list; the profile's `fault` hook applies them after `claims`.

What Entra does (Microsoft's ID token, access token and group claims documentation):
- JWTs: above 200 groups, no `groups`; `_claim_names` `{"groups": "src1"}` and `_claim_sources` `{"src1": {"endpoint": …}}`. Real tokens still carry the Azure AD Graph URL `https://graph.windows.net/{tenantID}/users/{userID}/getMemberObjects`; Microsoft tells apps to rely on the claim's presence, not on the URL.
- Tokens from the implicit flow (they travel in the URL): `hasgroups: true` ("always true if present") instead of `groups`. Microsoft's pages disagree on the limit: "a five-group limit … only if the user is in more than five groups" (group claims page) and "the limit is six" (Zero Trust page). We use "more than 5", the more specific statement.
- SAML: above 150 groups, the attribute `http://schemas.microsoft.com/claims/groups.link` with the Graph URL instead of the groups attribute.

## Goals / Non-Goals

**Goals:** the three overage forms at Entra's limits; a fault that forces them for small users; an `empty_groups` client setting under every profile.

**Non-Goals:** group object IDs instead of names; groups in access tokens; changing userinfo under Entra; an SP fault for SAML overage; serving or fetching the Graph URL.

## Decisions

1. **Where the overage is decided.** In the Entra `claims` hook, which runs after the standard claims: when `m["groups"]` is present and its length is over the limit (or the client's fault is `entra_groups_overage`), it deletes `groups` and adds the pointer or `hasgroups`. The hook already knows the user, the client and the kind of token; it needs to know whether the token comes from the authorization endpoint. `claimCtx.grant` is `""` for the authorization endpoint but also for the test API and userinfo, so a new field `claimCtx.front` (set by `issueAuthorizationResponse`'s call to `buildTokens`, through `tokenOpts`) says "returned by the authorization endpoint". Userinfo has its own kind (`claimsUserinfo`), which the hook already leaves early, so userinfo is unchanged, as the proposal says.
   - Alternative: decide in `standardClaims`. Rejected: that function knows nothing of profiles, and the "nothing" default of a hook keeps every other profile untouched.
   - The fault is applied in the same place, not in the `fault` hook, because it changes the same claim by the same rule; the hook reads `c.client.Fault`. `TestProfileClaimsKeepFaultClaims` still holds: neither form touches the protected claims.
2. **The URL** is built from `EntraTenantID()` and the same `objectID` as `oid`, so the two always agree: `https://graph.windows.net/<tid>/users/<oid>/getMemberObjects`. It is a constant format, not configurable.
3. **SAML** in `entraSAMLAttrs`: over 150 groups, the Entra groups attribute is replaced by `groups.link`. IdPify's own `groups` attribute (outside the Entra URIs) is left as it is: the Entra requirement says the existing attributes stay, and apps tested against Entra read Entra's URI. The attribute is added before signing, as all attributes are, so `bad_signature` and the cross-check are unaffected.
4. **`empty_groups`** is a client setting (`config.Client.EmptyGroups`, `store.Client.EmptyGroups`, `omitempty`), seeded like the others and on the admin client form as a checkbox ("Send an empty groups claim for users without groups"). `standardClaims` gets the client's choice through its callers (`buildTokens` has the client; userinfo has the token's client, possibly gone: then no empty claim). Profiles that shape `groups` themselves keep doing so: Okta's groups filter decides its claim, Cognito's `cognito:groups` is separate. Under Entra the empty array is sent like any other (zero groups is never overage).
5. **Limits as constants** in `profile_entra.go`: `entraJWTGroupLimit = 200`, `entraFrontGroupLimit = 5`, `entraSAMLGroupLimit = 150`. Not configurable: the fault covers testing with small users.

## Risks / Trade-offs

- An existing Entra setup with a test user over 200 groups now sees the pointer. That is the real behaviour and a fix; the docs say so.
- The Graph URL points at a retired API. That is what Entra sends; the docs tell users to treat it as a marker and call Microsoft Graph themselves.
- Making 201 groups in a test is heavy; the fault exists for that, and the limit tests build the user in Go.

## Test strategy

All end-to-end in `internal/server` (real code redemption, implicit response, SAML sign-in), plus config unit tests.
- Token endpoint overage: first failing test `TestEntraGroupsOverageToken` (201 groups → pointer; 200 → list; scope without groups → nothing; no profile → list).
- Authorization endpoint: `TestEntraGroupsOverageFront` with `response_type=id_token` (6 → `hasgroups`; 5 → list).
- SAML: `TestEntraGroupsOverageSAML` (151 → `groups.link`, assertion signature still verifies; 150 → attribute). The assertion goes through the existing `SAML_E2E_OUT` cross-check path unchanged; no new crypto.
- Fault: `TestEntraGroupsOverageFault` (2 groups → pointer; implicit → `hasgroups`; no groups → nothing); config: `TestProfileFaultsNeedProfile` gains the new fault (refused without Entra); the admin form's fault list under Entra.
- `empty_groups`: `TestEmptyGroupsClaim` (ID token and userinfo `[]`; default absent; scope without groups absent); config: `empty_groups` with a string is refused (DisallowUnknownFields and type check); admin form checkbox saved and shown.
