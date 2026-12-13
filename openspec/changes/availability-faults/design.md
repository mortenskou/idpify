# Design

## Context

Content faults are fields of a client or service provider, applied where tokens and assertions are built. Availability is a property of an endpoint, and some endpoints (discovery, the key set, SAML metadata) are fetched without naming a client. So outages are server state, not client settings, checked where a request reaches an endpoint.

Every endpoint a browser app calls is registered through `handleCORS` (`cors.go`), at its root path and at each profile route whose `alias` names it. That covers discovery, `jwks`, `token`, `userinfo`, `introspect`, `revoke`, `par` and `device_authorization`. Some profile routes serve one of these endpoints without CORS, and so without an alias: Google's PEM certificate map (`/oauth2/v1/certs`, the key set) and its `/o/oauth2/revoke`. `GET /saml/metadata` is a plain route.

## Goals / Non-Goals

**Goals:**
- One place decides whether a request is affected, for root and profile paths alike.
- Each mode behaves like the real failure as an HTTP client sees it.
- Test API, admin page and config share one type and one validation.

**Non-Goals:**
- Provider-specific outage bodies, network faults below HTTP, outages for browser pages or outgoing calls (see the proposal).

## Decisions

- **The role travels with the registration.** `handleCORS` already knows the table row (its root path), and the row's role follows from it (`/.well-known/*` → `discovery`, `/jwks` → `jwks`, …). It wraps the handler with `s.outageWrap(role, h)` inside `corsWrap`, so the outage applies after the CORS headers are set: a browser app then sees the 503 rather than a CORS error. The three profile routes that serve a role without a CORS alias (Google's certificate map and `/o/oauth2/revoke`, Firebase's certificate map) wrap their handler with `s.outageWrap(role, h)` where they are defined, and registration wraps `GET /saml/metadata` with `saml_metadata`. `TestProfileRoutesOutageRole` checks every profile: no route without an alias may use one of the endpoint handlers unwrapped. (A fourth `route` field was the first idea; it would have changed every profile's route literals for three routes.)
- **The outage list.** `outages` is a mutex-guarded slice of `outage{ID, Roles, Mode, DelayMS, Status, RetryAfter, ClientID, Count, Remaining, Configured bool}` in `Server`, kept in the order added. IDs are random UUIDs (`randomUUID`), so IDs from an earlier run never match. `match(role, clientID)` picks a matching outage with a `client_id` first, else the first matching one. It decrements `Remaining` under the lock, and an outage whose count reaches 0 is removed. Choosing and using up happen in one step, so concurrent requests can't use up more than `count`.
- **The client of a request**, used only when an active outage for the role has a `client_id` (so other requests are unchanged):
  - the user name of Basic authentication;
  - else `client_id` from a form body or a JSON body (Auth0's JSON paths). The body is read under the existing 1 MiB limit and put back for the handler (`io.NopCloser(bytes.NewReader(...))`);
  - else, at userinfo, the bearer token's `client_id`/`azp` claim, read without verifying it.

  Without one, only outages without a `client_id` match. This never authenticates anything.
- **Modes:**
  - `delay`: `select` on a timer, `r.Context().Done()` and the server's `stopping` channel, then the handler runs.
  - `status`: the status, `Retry-After`, `Cache-Control: no-store` and the JSON error body, written without calling the handler.
  - `drop`: `panic(http.ErrAbortHandler)`. Over HTTP/1.1 net/http closes the connection without writing anything; over HTTP/2 it resets the stream. The recovery middleware must re-panic `http.ErrAbortHandler` instead of logging it and answering 500, the one change to the existing recovery. It also has to happen before anything is written, which holds because the handler isn't called.
  - `hang`: waits for `r.Context().Done()`, `stopping`, or a 5-minute timer, then behaves like `drop`. `Server.Close` closes `stopping`. `main` calls `hs.Shutdown` before `srv.Close`, and `Shutdown` waits up to 5 s for active requests, so `Server` gets a `Stopping()` that closes the channel first: `main` calls it right before `Shutdown`.
  - `garbage`: the handler writes into a recorder (status, headers, body). The status and headers are then copied, `Content-Length` is set to half the body length, and that half is written. The request has had its full effect (a code is used up), as when a connection fails after the provider has done the work.
- **Validation in one place.** `config.Outage` with `Validate(clients)` returns an error naming the member. `config.Load` runs it for each entry with `outages[i]` in front. The test API decodes with `DisallowUnknownFields` into the same type, and the admin form fills the same type. Limits: `delay_ms` 1–120000, `retry_after` 0–86400, `count` ≥ 1, statuses 500/502/503/504. Members a mode doesn't use are refused rather than ignored, so a typo in the mode is visible.
- **Reset.** `/test/reset` replaces the list with fresh copies of the configured outages, with new IDs and full counts. It is added to the reset list of caches; CLAUDE.md's in-memory state paragraph names it.
- **Admin page.**
  - `/admin/outages` is in the sidebar, with a table of active outages (roles, mode, details, client, remaining count) and an "End" button per row, which is a ghost button with no confirmation dialog: ending an outage loses nothing.
  - "End all" is in the page header as a secondary button. The one primary button is "Add outage", which opens `/admin/outages/new`. The form's fields show or hide by mode through `data-` attributes in `app.js`; without JavaScript they are all shown, and the server's validation decides.
  - The dashboard gets an "Outages" row with the active count, as a warning badge when it is above 0.
- **Logging:** `s.log.Warn("outage", "id", …, "role", …, "mode", …, "client", …)` for each affected request, and an Info line at start per configured outage.

## Risks / Trade-offs

- [`hang` and `delay` hold goroutines and connections] → bounded by 5 minutes and 120 seconds, ended by the client closing the connection or the server stopping, and only the admin or the key holder can set them.
- [`garbage` runs the handler, so a token answer that's cut off has still used up the code] → intended and documented: it's the failure where the provider did the work and the answer got lost.
- [Re-panicking `http.ErrAbortHandler` in the recovery middleware] → the standard library's documented way to abort a handler; a test checks that another panic still gets 500 without its message.
- [Reading the body to find `client_id`] → only when a client-limited outage for that role is active, and within the existing limit.

## Migration Plan

Nothing to migrate: `outages` is optional, and the state is in memory.

## Open Questions

None.

## Test strategy

All end-to-end in `internal/server` (`outage_test.go`, `t.Parallel()`), against `httptest` servers, except config validation:

- **Modes:** one test per mode scenario.
  - `drop`: the client gets an error (`io.EOF` or a reset) and no response, and a later request succeeds.
  - `hang`: a client timeout of 200 ms. A second test checks that `Stopping()` ends a hanging request.
  - `delay`: measured against the server's clock only for the lower bound (no upper bound, so the test isn't timing-sensitive).
- **Roles:**
  - a table test over every role's root path;
  - the Entra token path, Google's certificate map and revoke path;
  - `TestProfileRoutesOutageRole` over every profile;
  - "Other paths are not affected" as a table over the listed paths.
- **Test API:** add/list/delete, delete all, each refusal, 404 for an unknown ID, and 401 without the key.
- **Admin:** a real admin session posting the form (with and without CSRF, invalid values), the dashboard count, and the 403 for non-admins. The new pages are added to `collectPages` so `webui_test.go` checks them, and they're checked in a browser in both themes at desktop and phone widths.
- **Config:** `internal/config` unit tests for each refusal, and loading `outages[0]`. Server: start with a configured outage, and the reset scenario.
- **Recovery:** `TestMiddlewareRecoversFromPanics` keeps passing (a plain panic still gives 500 without its message); a new case checks that `http.ErrAbortHandler` aborts the connection instead.
- **First failing test:** `TestOutageTokenStatusMidSignIn` (Spec: fault-injection / Token endpoint answers 503 in the middle of a sign-in).
