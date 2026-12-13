# Design

## Context

`scimValues(u)` maps a user to SCIM paths (fixed list `scimPaths`), `scimUserResource` turns them into a POST body, and `diffOps` compares them with what the target last got (`store.ProvisionedUser.Sent`) to build one PATCH, written in the target's style by `patchBody`. `externalId` comes from the profile hook `externalID` (Entra's object ID) or the user ID. Each run (`scimRun`) is serialised per target and holds the target and its records (`r.rec.Users`: IdPify user ID → app ID and sent values).

What Entra does (Microsoft's SCIM provisioning documentation): its user attribute table maps `mailNickname` → `externalId`, `jobTitle` → `title`, `manager` → the enterprise `manager`; its PATCH example for the manager is `{"op":"Add","path":"manager","value":[{"$ref":"…/scim/Users/<id>","value":"<id>"}]}`, the `$ref` pointing at the app's own Users endpoint and `value` the app's ID. The pages do not say what Entra sends when the manager is not provisioned yet or is removed; we leave it out, add it once the manager exists at the app, and remove it with the same `remove` the other attributes use.

## Goals / Non-Goals

**Goals:** `title`, `manager` and the `mailNickname` external ID as Entra sends them, the `external_id` target setting.

**Non-Goals:** configurable mappings; any other Entra attribute; looking managers up at the app; following a manager's rename.

## Decisions

1. **Values per target.** `scimValues` becomes `r.values(u)`, because two new values depend on the target: the external ID setting and the manager's app ID (`r.rec.Users[manager.ID].ID`). Everything else stays as it is. New paths in `scimPaths`: `title` and `<enterprise URN>:manager`. The manager value kept in `want`/`Sent` is the app ID string, so the existing diff decides add, replace and remove.
2. **Rendering the manager.** In the POST body, the enterprise extension gets `"manager": {"value": id}`. In `patchBody`: standard style `{"op":"replace","path":"<enterprise URN>:manager","value":{"value":id}}`; entra style `{"op":"Add","path":"manager","value":[{"$ref": base + "/Users/" + escaped id,"value":id}]}` for both new and changed values, as in Entra's example. A removal is `remove` (`Remove` in the entra style) with the enterprise path in both styles. The `$ref` is built from the stored base URL and the app's own ID, never from a claim.
3. **Who the manager is.** The `manager` claim, when a string, names a username (`store.UserByUsername`). It is left out when the claim names nobody, names the user themself, or the manager has no record at this target (not provisioned, out of scope, or deprovisioned with `delete`). A manager deprovisioned with `disable` keeps their record and app ID, so the reference stays, as the app still has the user.
4. **Updating reports.** After `reconcileUser` in a run, when the reconciled user's record was created or removed (compare the app ID before and after), the run walks the users that have a record at the target and a `manager` claim naming this user's username, and calls `updateUser` for each; the diff then adds or removes only `manager`. A deleted user's username is taken from the record's sent `userName`. The walk is linear in users, which is fine for a test IdP; it runs only when a record appears or disappears. A full provisioning run reconciles every user, so order does not matter: a report created before their manager is fixed when the manager is created.
5. **External ID.** `config.ProvisioningSeed.ExternalID` and `store.ProvisioningTarget.ExternalID` (`omitempty`), with choices `mail_nickname` and `object_id` checked like `patch_style` (the `choice` helper), seeded like the other target settings, and a select on the admin target form. Empty means `mail_nickname`. `mail_nickname`: the claim when a non-empty string, else `strings.Cut(username, "@")`'s first part. `object_id`: today's `profileExternalID`.
6. **Existing records.** A target provisioned before this change has `Sent` without `title` and `manager` and with the old `externalId`; the next reconcile of each user sends a PATCH for what now differs. No migration.

## Risks / Trade-offs

- Changing the default external ID makes the next change of each provisioned user send an `externalId` replace. That is what Entra's mapping does, and `object_id` keeps the old behaviour; the docs say so.
- Two users may get the same nickname (`alice@a`, `alice@b`). Entra's `mailNickname` is not guaranteed unique either; the `mail_nickname` claim lets a test set it, and lookups stay by `userName`.

## Test strategy

All end-to-end in `internal/server` against the existing fake SCIM server of the provisioning tests (it records every request), plus config unit tests.
- First failing test: `TestSCIMUserResource` (extended to expect `title` and the nickname `externalId`), then `TestSCIMTitleChanged`.
- External ID: `TestSCIMExternalID` (username, claim, `object_id`, changed setting → PATCH), the existing Entra test switched to `object_id`; config `TestProvisioningExternalIDInvalid`; admin `TestAdminTargetExternalID` (saved, refused with 400).
- Manager: `TestSCIMManager` (already provisioned → POST has it; provisioned later → PATCH standard style; names nobody; cleared → remove), `TestSCIMManagerEntraStyle` (exact operation with `$ref`), `TestSCIMManagerDeleted` (delete deprovisioning → reports get remove).
- No crypto or XML changes; no cross-check needed.
