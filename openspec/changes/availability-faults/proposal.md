# Proposal

## Why

IdPify can break what a provider answers (tokens, logout messages, SAML assertions, SCIM credentials, profile claims), but not whether it answers. Apps also need testing for a provider that is slow, returns 5xx, or stops answering: discovery failing at start, the token endpoint failing in the middle of a sign-in. Today nothing in IdPify can produce that.

## What Changes

- **Outages**: a new kind of fault that affects an endpoint's availability rather than its content. An outage names one or more endpoint **roles**, a **mode**, and optionally a `client_id` and a `count`.
  - Roles: `discovery`, `jwks`, `token`, `userinfo`, `introspect`, `revoke`, `par`, `device_authorization`, `saml_metadata`. A role covers IdPify's root path and every path of the active emulation profile that serves that endpoint (Entra's tenant token path is `token`, Google's certificate map is `jwks`, and so on).
  - Modes:
    - `delay`: the normal answer after `delay_ms` milliseconds (at most 120 000);
    - `status`: an HTTP 500, 502, 503 or 504 answer, with an optional `Retry-After`, without the request being handled;
    - `drop`: the connection is closed without any answer;
    - `hang`: no answer until the client gives up, or for at most 5 minutes, after which the connection is closed;
    - `garbage`: the request is handled normally, but the answer's body is cut off halfway, so it is not valid JSON or XML.
  - `client_id`: when set, only requests that name that client are affected (at the endpoints where a request names a client); others are answered normally.
  - `count`: when set, the outage affects that many matching requests and then ends; without it, it lasts until removed.
- **Three ways to switch outages on**, all with the same validation:
  - the **test API**: `POST /test/outages` (add), `GET /test/outages` (list), `DELETE /test/outages/{id}` and `DELETE /test/outages` (remove one or all); only with `test_mode.api_key`, like the rest of `/test/`;
  - an **admin page** at `/admin/outages`: list, add, end one, end all;
  - **`config.json`**: a new top-level `outages` array, active from start.
- `/test/reset` returns outages to the configured state: the ones from `config.json` are back, with their full counts, and others are removed.
- Each affected request writes a log line naming the outage, role and mode. The admin dashboard shows how many outages are active.

Out of scope:
- the sign-in and consent pages, `/authorize`, SAML SSO and SLO, the account and admin pages, and the test API itself: outages never apply to them;
- the Firebase Identity Toolkit paths and Google's `tokeninfo`;
- IdPify's own outgoing calls (back-channel logout, SAML SOAP, CIBA pings, SCIM), which have their own faults or targets;
- provider-specific error bodies for outages: a real outage usually answers from a load balancer or gateway, not from the provider's application, so the `status` body is the same for every profile;
- network-level faults below HTTP (DNS, TLS handshake failures, partial packets).

Compatibility:
- `config.json` gets a new optional top-level `outages` key. Files without it work as before, and unknown keys inside it are refused, as everywhere else.
- New endpoints under `/test/outages` and `/admin/outages`. No existing endpoint, stored JSON format or cookie changes.
- Outages live in memory only. They are not saved in the store or the sessions file. After a restart only the configured ones are active.

Security-relevant surface:
- An outage makes IdPify's own endpoints unavailable on purpose. Only an admin, the holder of the test API key, or whoever writes `config.json` can set one.
- `hang` and `delay` hold connections open, so both are bounded (`hang` 5 minutes, `delay` 120 seconds). A hanging request also ends when the server stops.
- The `client_id` match reads the client ID from the request without authenticating the client. It only chooses which requests an outage affects, and grants nothing.
- `drop` aborts the connection through the standard library's abort mechanism. The panic recovery must let that through rather than turn it into a 500.

## Capabilities

### New Capabilities

### Modified Capabilities
- `fault-injection`: adds outages (availability faults) next to the content faults, with their three switches and the reset behaviour.

## Impact

- `internal/config`: the `outages` array, its validation (roles, modes, statuses, limits, the client existing).
- `internal/server`: a new `outage.go` (the outage list, matching, the five modes, the role of each route), the CORS registration and profile routes (each endpoint gets its role), the SAML metadata route, the panic recovery (`drop`), `/test/reset`, the test API (`testapi.go`), an admin page and template, the dashboard row.
- Docs: `docs/faults.md` (a new "Outages" section), `docs/test-api.md`, `docs/configuration.md`, and the README's feature list.
- `examples/`: no example changes. An outage example could follow later.
