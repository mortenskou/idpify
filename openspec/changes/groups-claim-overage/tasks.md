# Tasks

## 1. Entra overage at the token endpoint

- [ ] 1.1 Test: `TestEntraGroupsOverageToken` covering "Token endpoint over the limit", "Token endpoint at the limit", "Scope without groups has no pointer" and "No overage without the Entra profile"; run it and see it fail on the missing pointer
- [ ] 1.2 Make it pass: limits and the Graph URL in `profile_entra.go`; the Entra `claims` hook replaces `groups` over 200 with `_claim_names`/`_claim_sources`

## 2. Entra overage at the authorization endpoint

- [ ] 2.1 Test: `TestEntraGroupsOverageFront` covering "Authorization endpoint over its limit" and "Authorization endpoint at its limit"; see it fail
- [ ] 2.2 Make it pass: `claimCtx.front` set for tokens returned by the authorization endpoint (through `tokenOpts`); the hook sends `hasgroups` over 5 there

## 3. Entra overage in SAML

- [ ] 3.1 Test: `TestEntraGroupsOverageSAML` covering "SAML over the limit" (signature still verifies) and "SAML at the limit"; see it fail
- [ ] 3.2 Make it pass: `entraSAMLAttrs` replaces the Entra groups attribute with `groups.link` over 150

## 4. The `entra_groups_overage` fault

- [ ] 4.1 Tests: `TestEntraGroupsOverageFault` covering "Overage forced for a small user", "Fault at the authorization endpoint" and "Fault for a user without groups"; config test for "Fault refused without the Entra profile"; see them fail
- [ ] 4.2 Make them pass: the fault in `config.ProfileFaults` and the Entra profile's `faults` list; the hook treats it as over the limit

## 5. `empty_groups`

- [ ] 5.1 Tests: `TestEmptyGroupsClaim` covering "Empty groups for a client that asks", "No groups claim by default" and "Empty groups needs the scope"; config test for "Empty groups setting is validated"; see them fail
- [ ] 5.2 Make them pass: `empty_groups` in `config.Client`, `store.Client` and seeding; `standardClaims` gets the client's choice from the ID token and userinfo paths
- [ ] 5.3 Test, then code: the admin client form shows, saves and re-renders the `empty_groups` checkbox (add the state to `collectPages` if the page changes)

## 6. Documentation

- [ ] 6.1 Docs: the Entra section of `docs/profiles.md` (overage forms, limits, the fault, the Graph URL as a marker), the `empty_groups` key in `docs/configuration.md`, the fault in `docs/faults.md`'s profile list; `examples/` if one shows the groups claim; CLAUDE.md's fault and profile notes

## 7. Verification

- [ ] 7.1 Run `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`, `go test -count=1 ./tools/release`, `sh tools/spectrace.sh`, `sh tools/crosscheck/run.sh` (the SAML assertions change) and `make check`; a browser check of the client form in both themes and widths
