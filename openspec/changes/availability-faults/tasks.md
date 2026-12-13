# Tasks

## 1. Configuration and validation

- [x] 1.1 Write `internal/config` tests for an outage's rules: each refusal of the test API scenario list (unknown role or mode, no role, status 404, `delay` without or with too large `delay_ms`, `count` 0, unknown client, unknown member, a member the mode does not use) and `outages[0]` / `status` for a `hang` with a status (Spec: fault-injection / Invalid configured outage); see them fail
- [x] 1.2 Add `config.Outage`, its `Validate`, and the top-level `outages` array to loading

## 2. The outage list and the status mode

- [x] 2.1 Write `TestOutageTokenStatusMidSignIn` (Spec: fault-injection / Token endpoint answers 503 in the middle of a sign-in), adding the outage directly on the server; see it fail
- [x] 2.2 Add the outage list (`outage.go`: add, remove, match with use-up), the role on `handleCORS` registrations, and the `status` mode
- [x] 2.3 Write `TestOutageCount` (Spec: fault-injection / Outage ends after its count) and `TestOutageOtherPathsUnaffected` (Spec: fault-injection / Other paths are not affected); see them fail or report if they pass
- [x] 2.4 Make them pass

## 3. Other modes

- [x] 3.1 Write `TestOutageDelay` (Spec: fault-injection / Slow discovery); see it fail
- [x] 3.2 Add `delay` and the server's stopping channel (`Stopping()`, called by `main` before `Shutdown`)
- [x] 3.3 Write `TestOutageDrop` (Spec: fault-injection / Key set connection dropped) and a recovery case for `http.ErrAbortHandler` next to `TestMiddlewareRecoversFromPanics`; see them fail
- [x] 3.4 Add `drop` and let the recovery middleware re-panic `http.ErrAbortHandler`
- [x] 3.5 Write `TestOutageHang` (Spec: fault-injection / Hanging userinfo) and `TestOutageHangEndsOnStop`; see them fail
- [x] 3.6 Add `hang`
- [x] 3.7 Write `TestOutageGarbage` (Spec: fault-injection / Truncated token answer); see it fail
- [x] 3.8 Add `garbage`

## 4. Roles on every path

- [x] 4.1 Write `TestOutageProfilePath` (Spec: fault-injection / Profile path shares the role), `TestOutageSAMLMetadata` (Spec: fault-injection / SAML metadata unavailable) and `TestProfileRoutesOutageRole` over every profile; see them fail
- [x] 4.2 Give Google's certificate map and revoke path and Firebase's certificate map their roles (their handlers wrapped where defined) and wrap `GET /saml/metadata`

## 5. Per-client outages

- [x] 5.1 Write `TestOutageClient` (Spec: fault-injection / Outage limited to one client), with the client ID in the form, in Basic authentication and in an Auth0 JSON body, and `TestOutageClientWins` (Spec: fault-injection / Client outage wins over a general one); see them fail
- [x] 5.2 Add the request's client lookup (Basic, form, JSON body, userinfo token claim) used only when a client-limited outage is active

## 6. Test API

- [x] 6.1 Write `TestOutageTestAPI` (Spec: fault-injection / Add, list and remove an outage), `TestOutageTestAPIDeleteAll` (Spec: fault-injection / Remove all outages), `TestOutageTestAPIInvalid` (Spec: fault-injection / Invalid outage refused), `TestOutageTestAPIUnknownID` (Spec: fault-injection / Unknown outage ID) and `TestOutageTestAPINeedsKey` (Spec: fault-injection / Outage API needs the key); see them fail
- [x] 6.2 Add `POST`, `GET` and `DELETE /test/outages` and `DELETE /test/outages/{id}`

## 7. Configured outages and reset

- [x] 7.1 Write `TestOutageFromConfig` (Spec: fault-injection / Outage from the configuration file) and `TestOutageResetRestoresConfigured` (Spec: fault-injection / Reset restores the configured outages); see them fail
- [x] 7.2 Load configured outages at start and restore them in `/test/reset`

## 8. Admin page

- [x] 8.1 Write `TestAdminOutages` (Spec: fault-injection / Admin adds and ends an outage), `TestAdminOutagesCSRF` (Spec: fault-injection / Admin form without CSRF token), `TestAdminOutagesInvalid` (Spec: fault-injection / Admin form with invalid values) and `TestAdminOutagesNeedsAdmin` (Spec: fault-injection / Outages page needs an admin), and add the pages to `collectPages`; see them fail
- [x] 8.2 Add the outages list and form pages, the sidebar entry, the dashboard row, and the mode-dependent fields in `app.js`
- [x] 8.3 Check the pages in a browser (Chromium) at desktop and phone widths, in both themes

## 9. Docs

- [x] 9.1 Add an "Outages" section to `docs/faults.md`, the endpoints to `docs/test-api.md`, `outages` to `docs/configuration.md`, a line in the README's feature list, and the outage list to CLAUDE.md (in-memory state, reset list, fault injection)

## 10. Verification

- [x] 10.1 Run `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`, `go test -count=1 ./tools/release`, `sh tools/spectrace.sh` and `make check`
