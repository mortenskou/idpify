# Troubleshooting

Common errors and surprises, and what to do about them.

- **An app fails and you don't know why**: run IdPify with `-log-level debug` (or `IDPIFY_LOG_LEVEL=debug`). Every refused request then gets a `refused` line naming the error and the check that failed; the answer's `X-Request-Id` (also on the error page) finds the request's lines, and when your app sends a W3C `traceparent`, its trace ID is in them as `trace_id`. See [Logging](configuration.md#logging).
- **`admin.username and admin.password are required`**: the `admin` block is missing or incomplete.
- **`unknown field "…"`**: a key in `config.json` is misspelled or doesn't exist. Check it against [Configuration](configuration.md).
- **`no configuration: config.json not found`**: there is no `config.json` in the working directory. Copy `config.example.json` (in every release archive) to `config.json`, pass `-config` with the file's path, or set [`IDPIFY_CONFIG`](configuration.md#configuration-in-an-environment-variable).
- **`idpify.exe` closes right away when double-clicked**: in 1.0.0, IdPify stopped with an error, usually the missing `config.json` above, and Windows closed its console window. Start it from PowerShell or a command prompt in its folder to see the message, or use 1.0.1 or later, which keeps the window open with the error until you press Enter.
- **"Windows protected your PC" or "cannot verify the app" on macOS**: the release binaries are not code-signed, so Windows SmartScreen and macOS warn about a file downloaded with a browser. Check it against `SHA256SUMS`, then allow it once: on Windows with `Unblock-File .\idpify.exe` in PowerShell or **More info → Run anyway**, on macOS with `xattr -d com.apple.quarantine ./idpify`. The Docker image and `go install` avoid the warning.
- **`both -config and IDPIFY_CONFIG are given`** or **`IDPIFY_CONFIG is set but empty`**: use one source. An empty value usually means a CI variable or secret did not resolve.
- **`environment variable … is not set`**: the file uses `${NAME}` and `NAME` is missing. Set it, or give a default with `${NAME:-default}` ([Environment variables](configuration.md#environment-variables)).
- **Passkey buttons fail or do nothing**: the page isn't a secure context, or the browser's address doesn't match `webauthn.rp_id` and `origins`. Use `http://localhost` or https, and open the UI on the issuer's hostname.
- **Login loops or the session isn't kept**: you're browsing on a different host or scheme than `issuer`. With an https issuer the cookies are `Secure` and won't be sent over plain http.
- **Your app rejects the redirect**: the redirect URI (OIDC) or ACS URL (SAML) must match what is registered exactly.
- **Your app rejects tokens after a restart**: with `in_memory` the signing key is new on every start. Refetch the JWKS or metadata, use a persistent `data_dir`, or set `signing.key` and `signing.certificate`.
- **Everyone is signed out after a restart**: expected, sessions live in memory. Set `sessions.persist` to keep them ([Sessions across restarts](configuration.md#sessions-across-restarts)).
- **No `refresh_token` in the token response**: add `offline_access` to the requested scope (and keep it checked on the consent page). See [Refresh tokens](oidc.md#refresh-tokens).
- **A change to `users`, `clients` or `service_providers` in the config has no effect**: seed entries are only created when missing. Edit them in the admin UI, set `"seed_mode": "overwrite"`, or delete `store.json` in the data directory to start over.
- **A browser app gets a CORS error**: its origin is not one of the client's redirect URI origins or `allowed_origins`. The server log has a `cors origin not allowed` line naming the origin and the client ([Browser apps (CORS)](oidc.md#browser-apps-cors)).
- **MSAL or another SDK refuses the authority or issuer**: it wants https. See [HTTPS in CI](ci.md#https-in-ci).
