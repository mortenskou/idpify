# Tasks

## 1. Title

- [ ] 1.1 Test: extend the user resource test for "User resource" (`title`) and add "Claims that are not strings" (`job_title` not a string) and "Title changed"; see them fail on the missing `title`
- [ ] 1.2 Make them pass: `title` from claim `job_title` in the mapping and `scimPaths`

## 2. External ID

- [ ] 2.1 Tests: "Nickname from the username", "Nickname from the claim", "Object ID setting", "Setting changed on a provisioned user", and "Entra mode external ID" with `object_id`; config test for "Unknown external ID setting"; see them fail
- [ ] 2.2 Make them pass: `external_id` in `config.ProvisioningSeed` (choice check), `store.ProvisioningTarget` and seeding; the mapping becomes per target (`r.values`) and picks the external ID
- [ ] 2.3 Test, then code: the admin target form shows and saves the setting and refuses an unknown value with 400 ("Unknown setting on the admin form"); add the state to `collectPages` if the page changes

## 3. Manager

- [ ] 3.1 Tests: "Manager already provisioned", "Manager claim names nobody" and "Manager claim cleared"; see them fail
- [ ] 3.2 Make them pass: the manager's app ID in the mapping, the enterprise `manager` in the POST body, standard-style replace and remove
- [ ] 3.3 Tests: "Manager provisioned later" and "Manager removed from the app"; see them fail
- [ ] 3.4 Make them pass: after a user's record appears or disappears, update the provisioned users whose `manager` claim names them
- [ ] 3.5 Test: "Manager in the Entra PATCH style"; see it fail; then the entra-style `Add` with `$ref` in `patchBody`

## 4. Documentation

- [ ] 4.1 Docs: the attribute mapping table and the target keys in `docs/provisioning.md` (title, manager and when it is sent, external ID and the setting), `docs/configuration.md` if it lists target keys, `examples/` that show a SCIM request body or target, and CLAUDE.md's provisioning note

## 5. Verification

- [ ] 5.1 Run `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`, `go test -count=1 ./tools/release`, `sh tools/spectrace.sh` and `make check`; a browser check of the target form in both themes and widths
