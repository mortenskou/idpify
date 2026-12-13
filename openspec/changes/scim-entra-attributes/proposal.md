# Proposal

## Why

IdPify's SCIM client follows Entra ID's default attribute mapping, but three parts of that mapping are missing or different, so apps cannot be tested against what Entra really sends:
- Entra sends `jobTitle` as `title`; IdPify sends no title.
- Entra sends the user's manager as a reference to the manager's resource in the app (the enterprise extension's `manager`); IdPify sends none, and apps that build an org chart from it cannot be tested.
- Entra sends `mailNickname` as `externalId` by default; IdPify sends the user ID (the object ID under the Entra profile), which is not what an app connected to Entra receives.

## What Changes

- **`title`** from a user's `job_title` claim, in the user resource and in PATCH requests, like the other mapped attributes.
- **`manager`** (enterprise extension) from a user's `manager` claim, which names the manager's username. It is sent as `{"value": "<the manager's ID in the app>"}`, and only once the manager is provisioned to the same target; until then it is left out. When the manager is created at the app, the users who report to them get a PATCH that adds it; when the manager is removed from the app, or the claim changes or is cleared, it is replaced or removed. With the `entra` PATCH style it is sent as Entra does (`"op": "Add"`, `"path": "manager"`, a value list with `$ref` and `value`).
- **`externalId` is `mailNickname` by default**, as in Entra: a user's `mail_nickname` claim, else the username up to its `@`. A new target setting, `external_id`, chooses `mail_nickname` (default) or `object_id` (the previous behaviour: the user ID, or the Entra object ID under the Entra profile). In `config.json` (`provisioning[].external_id`) and on the admin target form.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `provisioning`: the user mapping gains `title` and `manager`, and `externalId` follows the new `external_id` setting with `mail_nickname` as the default.

## Impact

- **config.json:** a new optional target key `external_id` (`mail_nickname` or `object_id`). Existing files load unchanged.
- **Stored JSON:** the target record gains an optional `external_id`; older stores load unchanged and mean `mail_nickname`. The recorded "last sent" values gain the new paths; older records simply lack them.
- **Behaviour change for existing setups:** apps now receive `mailNickname` as `externalId`, and the next change to an already provisioned user sends a PATCH replacing it. This mirrors Entra's default and is treated as a fix within 1.x; `external_id: "object_id"` keeps the old value.
- **Endpoints and cookies:** none change.
- **Security-relevant surface:** outbound SCIM requests. Requests still go only below the target's base URL; the manager's ID comes from IdPify's own record of what the app answered, and the `$ref` is built from the base URL, never from a claim. Claims are sent only when they are strings, as today.
- **Out of scope:** other attributes of Entra's mapping not listed here; configurable mappings; a manager named by anything but username; following a username change of the manager (the claim then names nobody and the reference is removed); looking the manager up at the app (only IdPify's own record is used).
