# operation Specification

## Purpose
Running IdPify: startup and its configuration source, the configuration file, seeding the store from it, storage, HTTP hardening, and the test API for driving it from tests.

## Requirements

### Requirement: Command line
The binary SHALL take `-config` with the path of the configuration file and `-version` to print its version. An unknown flag MUST exit with status 2. Any startup failure MUST exit with status 1 and a log line that says which stage failed.

#### Scenario: Version and help
- **WHEN** the binary is run with `-version`, or with `-h`
- **THEN** it prints `idpify <version>`, or its flags, and exits 0

#### Scenario: Unknown flag
- **WHEN** the binary is run with a flag it does not know
- **THEN** it exits 2 naming the flag

#### Scenario: Startup failures
- **WHEN** the configuration is missing or invalid, the store cannot be opened, the port is taken, or the TLS files do not exist
- **THEN** it exits 1 with a log line naming the stage and the cause

### Requirement: An error stays readable in a window of its own
When IdPify runs in a console window that no other process shares, as when its executable is started from Explorer on Windows, and it stops with an error, it SHALL print, after the error, that it stopped with an error and that Enter closes the window, and SHALL exit with the error's exit code only after a line or the end of input is read. Started from a terminal whose console other processes share, or stopping without an error, it MUST exit at once without reading any input.

#### Scenario: Error in a window of its own
- **GIVEN** IdPify running in a console window of its own, in a folder without `config.json`
- **WHEN** it stops with the configuration error
- **THEN** it prints the error and "Press Enter to close this window", reads one line, and only then exits with code 1

#### Scenario: Error in a terminal
- **GIVEN** IdPify started from a terminal that other processes share, in a folder without `config.json`
- **WHEN** it stops with the configuration error
- **THEN** it exits with code 1 at once and reads no input

#### Scenario: Stopping without an error in a window of its own
- **GIVEN** IdPify running in a console window of its own
- **WHEN** it stops without an error (exit code 0)
- **THEN** it exits at once and reads no input

### Requirement: Serving and stopping
The server SHALL listen on the configured address, answer `GET /healthz` with 200 "ok", and stop cleanly with status 0 on SIGINT or SIGTERM, after which the port MUST be closed.

#### Scenario: Serves and stops
- **WHEN** the server is started and then told to stop
- **THEN** it answered discovery with the configured issuer, logs that it stopped, exits 0, and the port no longer accepts connections

#### Scenario: Stops on SIGTERM
- **WHEN** the running process receives SIGTERM
- **THEN** it exits 0 and logs that it stopped

#### Scenario: Health check and root
- **WHEN** a client requests `/healthz`, `/`, an unknown path, or posts to a GET-only route
- **THEN** the responses are 200 "ok", a redirect to `/account`, 404 and 405

### Requirement: The signing key is created once and kept
Without a configured signing key, on-disk storage SHALL get a 2048-bit or larger RSA key and self-signed certificate in the data directory on first start, readable only by the owner, reused on later starts until a key rotation replaces it. A missing or unusable certificate SHALL be rebuilt for the existing key. A damaged key file MUST stop startup and MUST NOT be replaced. With `in_memory` a new key SHALL be made on each start and nothing written.

#### Scenario: Key reused
- **GIVEN** on-disk storage and no configured signing key
- **WHEN** the server restarts with the same data directory
- **THEN** the key and certificate are the same and a token issued before the restart still verifies

#### Scenario: Certificate rebuilt
- **GIVEN** an existing key file in the data directory
- **WHEN** the certificate file is missing, unreadable or belongs to another key
- **THEN** a new certificate is written for the existing key

#### Scenario: Damaged key
- **WHEN** the key file is not a usable RSA key
- **THEN** startup fails and the file is unchanged

#### Scenario: Key in memory
- **GIVEN** in-memory storage and no configured signing key
- **WHEN** the key is made
- **THEN** the certificate matches the key and no file is written

#### Scenario: Unwritable location
- **WHEN** the data directory, key file or certificate file cannot be written
- **THEN** startup fails with an error

### Requirement: TLS
The server SHALL serve plain HTTP by default, HTTPS with the configured certificate and key files, or HTTPS with a self-signed certificate it generates for the issuer's host. The self-signed certificate SHALL be kept in the data directory and reused, or held in memory with `in_memory`. TLS versions below 1.2 MUST be refused.

#### Scenario: Self-signed on disk
- **WHEN** the server runs with `tls.self_signed` and a data directory
- **THEN** a client that trusts the stored certificate connects with full verification, and a TLS 1.1 client is refused

#### Scenario: Self-signed in memory
- **WHEN** the server runs with `tls.self_signed` and `in_memory`
- **THEN** it serves HTTPS and writes nothing

#### Scenario: Certificate and key files
- **WHEN** the server runs with `tls.cert` and `tls.key`
- **THEN** it serves HTTPS with that certificate

#### Scenario: Self-signed certificate contents
- **WHEN** a self-signed certificate is generated for a hostname or an IP address
- **THEN** it names that host as a DNS or IP subject alternative name, is reused on the next start, is regenerated when its files are damaged, and a client trusting another certificate refuses it

### Requirement: A configured signing key is used
When `signing.key` and `signing.certificate` are set, the system SHALL sign with that key, until a key rotation, and publish that certificate and key, with a key ID derived from the key, with on-disk and in-memory storage alike, and MUST NOT read or write signing files in the data directory. The key SHALL be a PEM PKCS#8 or PKCS#1 RSA key of at least 2048 bits and the certificate a PEM certificate for it. Startup MUST fail, naming the file and the problem, otherwise.

#### Scenario: Same key on every start in memory
- **GIVEN** in-memory storage and a configured key and certificate
- **WHEN** the server is started twice
- **THEN** both times the JWKS has the same key and key ID, the metadata has the configured certificate, and an ID token from the first start verifies against the second start's JWKS

#### Scenario: Data directory untouched
- **GIVEN** on-disk storage, an empty data directory and a configured key and certificate
- **WHEN** the server starts and issues a token
- **THEN** the token is signed with the configured key and no signing file exists in the data directory

#### Scenario: PKCS#1 key
- **GIVEN** a configured key in PKCS#1 (`RSA PRIVATE KEY`) form
- **WHEN** the server starts
- **THEN** it uses the key

#### Scenario: Certificate for another key
- **WHEN** the configured certificate belongs to a different key
- **THEN** startup fails saying the certificate does not match the key

#### Scenario: Unusable key file
- **WHEN** the configured key file is missing, not PEM, an EC key, or a 1024-bit RSA key
- **THEN** startup fails naming the key file and the problem

### Requirement: Defaults
A configuration that names only the admin's username and password SHALL be valid. The defaults SHALL be: issuer `http://localhost:8080`, listen `:8080`, data directory `./data`, on-disk storage, no TLS, no configured signing key, seed mode `create`, admin name "Administrator", access and ID tokens 1 hour, refresh tokens 24 hours, sessions 8 hours, test mode off, and no seeded users, clients or service providers.

#### Scenario: Minimal configuration
- **GIVEN** a configuration with only the admin block
- **WHEN** it is loaded
- **THEN** every other setting has its default, including seed mode `create` and no signing key

#### Scenario: Explicit values
- **GIVEN** a configuration that sets every field, including `seed_mode`, `signing`, and a user's `id` and `disabled`
- **WHEN** it is loaded
- **THEN** each value is used as written

#### Scenario: Example configuration
- **GIVEN** the repository's `config.example.json`
- **WHEN** it is loaded
- **THEN** it is valid

### Requirement: Settings derived from the issuer
The issuer SHALL be stored without trailing slashes. The WebAuthn relying party ID SHALL default to the issuer's host and the allowed origin to the issuer's scheme, host and port, without any path. Cookies and redirects SHALL be treated as secure exactly when the issuer uses `https`. Explicit WebAuthn settings SHALL win.

#### Scenario: Derived values
- **WHEN** configurations with issuers on localhost, an IP address, an IPv6 address, a custom port and a path are loaded
- **THEN** the relying party ID, origin and secure flag follow from each issuer

### Requirement: Invalid configurations are refused with a clear message
Loading MUST fail, naming the problem, when the file is missing or not valid JSON, contains an unknown field at any level, has an issuer that is not an absolute `http` or `https` URL with a host, lacks the admin username or password, has a client without `client_id` or a confidential client without a secret, has a service provider without an entity ID or ACS URL, or has a duration that is not a string such as `"1h"`.

#### Scenario: Unknown field
- **WHEN** the file contains a misspelled or unknown field at the top level or in a nested block
- **THEN** loading fails naming the field

#### Scenario: Invalid issuer
- **WHEN** the issuer has no scheme, no host, another scheme, or cannot be parsed
- **THEN** loading fails saying the issuer must be an absolute http(s) URL

#### Scenario: Missing admin
- **WHEN** the admin block, its username or its password is missing
- **THEN** loading fails saying both are required

#### Scenario: Invalid client or service provider
- **WHEN** a client has no `client_id`, a confidential client has no secret, or a service provider has no entity ID or no ACS URL
- **THEN** loading fails naming the entry

#### Scenario: Invalid duration
- **WHEN** a lifetime is a number, empty, has no unit or cannot be parsed
- **THEN** loading fails with a message about the duration

#### Scenario: Missing or malformed file
- **WHEN** the file does not exist, is empty, truncated, not JSON, or has the wrong type for a field
- **THEN** loading fails

#### Scenario: Public client without a secret
- **WHEN** a public client has no secret
- **THEN** the configuration is valid

### Requirement: Lifetimes are positive and the file holds one document
A lifetime that is written in the file MUST be greater than zero, and the file MUST contain a single JSON object followed by nothing but whitespace. The system MUST refuse a configuration that breaks either rule, so that a typing mistake cannot silently produce tokens that are never valid or settings that are ignored. A lifetime that is left out SHALL get its default.

#### Scenario: Negative or zero lifetime
- **WHEN** a lifetime is `"-1h"` or `"0s"`
- **THEN** loading fails naming the setting

#### Scenario: Lifetime left out
- **WHEN** one lifetime is set to a positive value and the others are left out
- **THEN** the configuration loads with that value and the defaults for the others

#### Scenario: Content after the JSON object
- **WHEN** the file has a second object, a stray bracket or other text after the closing brace
- **THEN** loading fails saying there is content after the configuration

#### Scenario: Whitespace after the JSON object
- **WHEN** the file ends with spaces, tabs or newlines after the closing brace
- **THEN** the configuration loads

### Requirement: Seed entries are unique
The system MUST refuse a configuration in which two users have the same username in any letter case, a user has the admin's username, two clients have the same `client_id`, or two service providers have the same entity ID. The error SHALL name the kind of entry and the repeated value, so that no entry is ever silently ignored.

#### Scenario: Distinct entries
- **WHEN** every user, client and service provider has its own name
- **THEN** the configuration loads

#### Scenario: Duplicate username
- **WHEN** two users are named `alice` and `Alice`
- **THEN** loading fails naming the username

#### Scenario: User with the admin's username
- **WHEN** a user entry has the same username as the admin block, in any letter case
- **THEN** loading fails naming the username

#### Scenario: Duplicate client or service provider
- **WHEN** two clients share a `client_id`, or two service providers share an entity ID
- **THEN** loading fails naming the repeated value

### Requirement: Environment variables in string values
After the file is parsed, every string value SHALL have `${NAME}` replaced by environment variable `NAME`, and `${NAME:-default}` by that variable or, when unset or empty, by `default`. `$${` SHALL stand for a literal `${`. Loading MUST fail, naming the variable or the malformed text, when a variable without a default is unset or a reference is malformed. Object keys, numbers and booleans SHALL NOT be substituted.

#### Scenario: Variable replaced
- **GIVEN** `IDP_ADMIN_PASSWORD` is set to `s3cret` and the admin password is `"${IDP_ADMIN_PASSWORD}"`
- **WHEN** the configuration is loaded
- **THEN** the admin password is `s3cret`

#### Scenario: Default used
- **GIVEN** `IDP_ISSUER` is unset and the issuer is `"${IDP_ISSUER:-http://localhost:9000}"`
- **WHEN** the configuration is loaded
- **THEN** the issuer is `http://localhost:9000`

#### Scenario: Several variables and plain text in one value
- **GIVEN** `HOST` is `app.test` and `PORT` is `8443`, and a redirect URI is `"https://${HOST}:${PORT}/callback"`
- **WHEN** the configuration is loaded
- **THEN** the redirect URI is `https://app.test:8443/callback`

#### Scenario: Value that looks like JSON stays a string
- **GIVEN** `SECRET` is set to `"," "admin": true`
- **WHEN** a client secret `"${SECRET}"` is loaded
- **THEN** the client secret is exactly that text and nothing else in the configuration changes

#### Scenario: Literal dollar sign
- **GIVEN** one password written as `"pa$${word}"` and another as `"pa$word"`
- **WHEN** the configuration is loaded
- **THEN** the passwords are `pa${word}` and `pa$word`, and no variable is looked up

#### Scenario: Unset variable
- **GIVEN** `IDP_MISSING` is unset
- **WHEN** a configuration using `"${IDP_MISSING}"` is loaded
- **THEN** loading fails with a message naming `IDP_MISSING`

#### Scenario: Malformed reference
- **WHEN** a configuration contains `"${UNCLOSED"`, `"${}"` or `"${1BAD}"`
- **THEN** loading fails with a message quoting the malformed text

### Requirement: Choice values are checked
Loading MUST fail when `mfa`, `fault`, `nameid_format`, `slo_binding`, `encryption_method` or `key_transport` has a value that kind of entry does not accept, with a message naming the entry, the field, the value and the accepted values. Empty SHALL mean the default. Short names and full URIs SHALL both be accepted, `slo_binding` in any letter case. Client faults and service provider faults are separate lists.

#### Scenario: Accepted values
- **GIVEN** clients and service providers with `mfa` `optional`, `required` and `none`; users with `mfa` `optional` and `required`; client faults `expired`, `wrong_audience`, `wrong_issuer`, `bad_signature`, `missing_nonce`, `wrong_nonce`; service provider faults `expired`, `wrong_audience`, `wrong_issuer`, `bad_signature`, `unsigned`; and every short name and full URI of `nameid_format`, `slo_binding` (also as `POST`), `encryption_method` and `key_transport`
- **WHEN** the configuration is loaded
- **THEN** it is valid

#### Scenario: User MFA policy none
- **WHEN** a user has `"mfa": "none"`, which only clients and service providers accept
- **THEN** loading fails naming the user and `mfa`

#### Scenario: Misspelled MFA policy
- **WHEN** a client has `"mfa": "requird"`
- **THEN** loading fails naming the client, `mfa`, `requird` and the accepted values

#### Scenario: Fault of the other protocol
- **WHEN** a client has `"fault": "unsigned"`, which only service providers accept
- **THEN** loading fails naming the client and `fault`

#### Scenario: Unknown SAML setting
- **WHEN** a service provider has an unknown `nameid_format`, `slo_binding`, `encryption_method` or `key_transport`
- **THEN** loading fails naming the service provider and the field

### Requirement: Pipeline settings are validated
Loading MUST fail, naming the problem, when `seed_mode` is not `create` or `overwrite`; when only one of `signing.key` and `signing.certificate` is set; when a user's or the admin's `id` is not 1 to 64 characters of letters, digits, `.`, `_`, `~` and `-`; or when two of these IDs are equal.

#### Scenario: Valid pipeline settings
- **GIVEN** `seed_mode` `overwrite`, both signing paths, and distinct IDs `admin-1` and `alice.test`
- **WHEN** the configuration is loaded
- **THEN** it is valid

#### Scenario: Unknown seed mode
- **WHEN** `seed_mode` is `"replace"`
- **THEN** loading fails naming `seed_mode` and the accepted values

#### Scenario: Half a signing key
- **WHEN** `signing.key` is set and `signing.certificate` is not, or the other way round
- **THEN** loading fails saying both are needed

#### Scenario: Invalid user ID
- **WHEN** a user's `id` is `"a b"`, `"x/y"` or 65 characters long
- **THEN** loading fails naming the user and `id`

#### Scenario: No fixed ID
- **WHEN** a user's `id` is left out or `""`
- **THEN** the configuration is valid and the user gets a generated ID

#### Scenario: Duplicate user ID
- **WHEN** two users, or a user and the admin, have the same `id`
- **THEN** loading fails naming the ID

### Requirement: Configuration from an environment variable
When the environment variable `IDPIFY_CONFIG` is set to a non-empty value and no `-config` flag is given, the system SHALL read the whole JSON configuration from that value instead of a file, with the same rules as a file: one JSON object, unknown settings refused, `${NAME}` substitution after parsing, defaults and validation. Errors MUST name `IDPIFY_CONFIG` as the source.

#### Scenario: Configuration read from the variable
- **GIVEN** no configuration file and `IDPIFY_CONFIG` holding a valid configuration with issuer `http://localhost:8080` and `"in_memory": true`
- **WHEN** the binary starts without `-config`
- **THEN** `GET /healthz` answers 200 `ok` and the discovery document's `issuer` is `http://localhost:8080`

#### Scenario: Variables substituted in the variable's configuration
- **GIVEN** `IDP_ADMIN_PASSWORD` set to `s3cret` and `IDPIFY_CONFIG` with the admin password `"${IDP_ADMIN_PASSWORD}"`
- **WHEN** the configuration is loaded
- **THEN** the admin password is `s3cret`

#### Scenario: Invalid configuration in the variable
- **GIVEN** `IDPIFY_CONFIG` holding `{"isuer": "http://localhost:8080"}`
- **WHEN** the binary starts
- **THEN** it exits 1 with a log line naming `IDPIFY_CONFIG` and the unknown setting `isuer`

### Requirement: One configuration source
The system SHALL take its configuration from exactly one source. A `-config` flag together with a set `IDPIFY_CONFIG` MUST stop startup naming both; a set but empty `IDPIFY_CONFIG` MUST stop startup. With neither, it SHALL read `config.json` from the working directory and, when that file is missing, the error MUST name both `-config` and `IDPIFY_CONFIG`. A set `IDPIFY_CONFIG` SHALL win over that default file, with a warning.

#### Scenario: Both sources given
- **GIVEN** `IDPIFY_CONFIG` holding a valid configuration
- **WHEN** the binary starts with `-config other.json`
- **THEN** it exits 1 with a log line naming `-config` and `IDPIFY_CONFIG`, and does not listen

#### Scenario: Empty variable
- **GIVEN** `IDPIFY_CONFIG` set to an empty string and a valid `config.json` in the working directory
- **WHEN** the binary starts
- **THEN** it exits 1 with a log line saying `IDPIFY_CONFIG` is set but empty

#### Scenario: Neither source
- **GIVEN** `IDPIFY_CONFIG` unset and no `config.json` in the working directory
- **WHEN** the binary starts without `-config`
- **THEN** it exits 1 with a log line naming `-config` and `IDPIFY_CONFIG`

#### Scenario: Default file without the variable
- **GIVEN** `IDPIFY_CONFIG` unset and a valid `config.json` in the working directory
- **WHEN** the binary starts without `-config`
- **THEN** it serves with that file's issuer, as before this change

#### Scenario: Variable wins over the default file
- **GIVEN** a `config.json` with issuer `http://file.test` in the working directory and `IDPIFY_CONFIG` with issuer `http://env.test`
- **WHEN** the binary starts without `-config`
- **THEN** the discovery document's `issuer` is `http://env.test` and the log has a warning that `config.json` is ignored

### Requirement: Configuration content is not logged
Log lines and error messages SHALL name the configuration's source and MUST NOT contain the value of a password, secret, key or token setting, whether the configuration comes from a file or from `IDPIFY_CONFIG`. The startup log line SHALL name the source.

#### Scenario: Source in the startup log
- **GIVEN** a valid configuration in `IDPIFY_CONFIG`
- **WHEN** the binary starts
- **THEN** the "idpify listening" log line has `config=IDPIFY_CONFIG`

#### Scenario: Secret not in the error
- **GIVEN** `IDPIFY_CONFIG` with a client secret `s3cret-canary` and an invalid lifetime `"0s"`
- **WHEN** the binary starts
- **THEN** it exits 1, the log names `IDPIFY_CONFIG` and the lifetime setting, and no log line contains `s3cret-canary`

### Requirement: The container image reads either source
The container image SHALL start with the configuration file mounted at its working directory's `config.json`, or with `IDPIFY_CONFIG` and no mounted file, without extra arguments. Passing `-config` to the image MUST still select a file.

#### Scenario: Image with the variable
- **GIVEN** the image built from this commit
- **WHEN** it runs with `IDPIFY_CONFIG` holding a valid in-memory configuration and no volume
- **THEN** `GET /healthz` on the published port answers 200 `ok`

#### Scenario: Image with a mounted file and the variable plus a flag
- **GIVEN** the image built from this commit and a configuration file mounted at `/idp/config.json`
- **WHEN** it runs without the variable, and again with `IDPIFY_CONFIG` set and `-config /idp/config.json` appended
- **THEN** the first serves with the file, and the second exits 1 naming both sources

### Requirement: The admin block is authoritative
On every start the system SHALL create or update the user named in the admin block so that it is an enabled administrator, marked as config-managed, with the configured password, email, name and MFA requirement. Changes made to these at runtime MUST be overwritten. An unchanged password SHALL NOT be re-hashed.

#### Scenario: Admin re-applied
- **GIVEN** the admin's password, admin right and disabled state were changed in the store
- **WHEN** the server restarts with the same configuration
- **THEN** the admin keeps its ID, is an enabled, config-managed administrator, and signs in with the configured password only

#### Scenario: Admin block changed
- **WHEN** the server restarts with a new admin password and MFA requirement
- **THEN** the new password and requirement apply and the old password does not

#### Scenario: Unchanged password
- **WHEN** the server restarts with the same admin password
- **THEN** the stored password hash is unchanged

### Requirement: Other seed entries are created only when missing
In seed mode `create` users, clients and service providers from the configuration SHALL be created when no entry with that username, `client_id` or entity ID exists. Existing entries MUST NOT be modified, so runtime edits survive. A deleted entry SHALL be created again on the next start. A configuration file that lists the same key twice MUST NOT be seeded at all: startup SHALL fail before anything is stored.

#### Scenario: Runtime edits survive
- **GIVEN** seed mode `create`, and a seeded user, client and service provider were edited at runtime
- **WHEN** the server restarts
- **THEN** the edits are still there

#### Scenario: Deleted entries return
- **GIVEN** a seeded user and client were deleted at runtime
- **WHEN** the server restarts
- **THEN** they exist again as configured

#### Scenario: Duplicate entries
- **WHEN** the server is started with a configuration file that lists a `client_id` twice
- **THEN** it exits with status 1, logs which entry is repeated, and writes no store file

### Requirement: Seed values are normalised
Seeding SHALL store a user's password hashed, enable TOTP when a secret is given, drop a secret given for a public client, and map the accepted short and long forms of MFA policies, NameID formats, logout bindings and encryption algorithms to their canonical values, using the defaults (MFA `optional`, email NameID, Redirect binding, AES-256-GCM, RSA-OAEP with MGF1-SHA1) when a value is empty. Unknown values never reach seeding: loading the configuration refuses them.

#### Scenario: Seeded content
- **GIVEN** a configuration with users, clients and service providers in various forms
- **WHEN** it is seeded
- **THEN** each stored entry has the configured values, with defaults where a value was empty

#### Scenario: Normalised names
- **GIVEN** policies, NameID formats, bindings and algorithms in short, long and mixed-case forms
- **WHEN** they are seeded
- **THEN** each maps to its canonical value, and an unknown value is refused before seeding with a message naming the field

### Requirement: Invalid seed data stops startup
Startup MUST fail with a message naming the entry when a seeded user has an invalid TOTP secret or a blank username, a client has a blank `client_id`, or a service provider has a blank entity ID, a certificate that does not parse, or encryption without a usable certificate.

#### Scenario: Invalid seed entry
- **WHEN** the configuration contains one such entry
- **THEN** startup fails with an error that mentions seeding and names the entry

### Requirement: Overwrite seed mode makes the file authoritative
In seed mode `overwrite`, on every start each configured user, client and service provider SHALL be created when missing and otherwise set to exactly the configured values, with a left-out field taking its default. A user's ID, passkeys, creation time and last sign-in, and other entries' creation time, SHALL be kept. Entries not in the file MUST be left unchanged. The admin block SHALL be applied as in `create` mode.

#### Scenario: Edits are replaced
- **GIVEN** seed mode `overwrite`, and a seeded user's password, groups and disabled state, a client's secret and redirect URIs, and a service provider's ACS URL were changed at runtime
- **WHEN** the server restarts
- **THEN** each has the configured values again, the old password and client secret no longer work, and the user keeps its ID and passkeys

#### Scenario: Changed file applies on restart
- **GIVEN** seed mode `overwrite` and an existing client
- **WHEN** the server restarts with a new `mfa` and `fault` for that client in the file
- **THEN** the client has the new policy and fault

#### Scenario: Removed setting returns to its default
- **GIVEN** seed mode `overwrite` and a seeded user with `totp_secret` and `mfa` `required`
- **WHEN** the server restarts with both removed from the user's entry
- **THEN** the user has TOTP off and no MFA requirement

#### Scenario: Entries not in the file are kept
- **GIVEN** seed mode `overwrite`, and a user and client created in the admin UI
- **WHEN** the server restarts
- **THEN** both still exist unchanged

#### Scenario: Create mode keeps edits
- **GIVEN** seed mode `create` and a seeded client whose redirect URIs were edited
- **WHEN** the server restarts
- **THEN** the edited redirect URIs are kept

#### Scenario: Overwrite that cannot be saved
- **GIVEN** seed mode `overwrite` and a store that cannot be written
- **WHEN** the server starts
- **THEN** startup fails naming the entry and the stored entry is unchanged

### Requirement: Fixed user IDs
A user or admin with an `id` in the configuration SHALL be created with that ID, so its OIDC `sub` and persistent SAML NameID are the same on every start, also with in-memory storage. A user without an `id` SHALL get a generated ID. Startup MUST fail, naming the user, when the configured `id` differs from the ID of the stored user with that username, or is already the ID of another stored user, and MUST NOT rename or replace either user.

#### Scenario: Same subject on every start
- **GIVEN** in-memory storage and a user with `"id": "alice-1"`
- **WHEN** the server is started twice and the user signs in to an OIDC client and to a SAML service provider with persistent NameID each time
- **THEN** the ID token `sub` and the NameID are `alice-1` both times

#### Scenario: Admin with a fixed ID
- **GIVEN** the admin block has `"id": "admin-1"`
- **WHEN** the server starts with an empty store
- **THEN** the admin's ID is `admin-1`

#### Scenario: Configured ID differs from the stored one
- **GIVEN** a stored user `alice` with a generated ID
- **WHEN** the server starts with `alice` configured with `"id": "alice-1"`
- **THEN** startup fails naming `alice`, and the stored user keeps its ID

#### Scenario: Configured ID belongs to another user
- **GIVEN** a stored user `bob` whose ID is `user-7`
- **WHEN** the server starts with a new user `carol` configured with `"id": "user-7"`
- **THEN** startup fails naming `carol` and `bob` is unchanged

### Requirement: Disabled users can be seeded
A user with `disabled: true` in the configuration SHALL be stored disabled, so it cannot sign in. The admin block has no `disabled` setting: the admin is always enabled.

#### Scenario: Seeded disabled user
- **GIVEN** a user seeded with `"disabled": true` and a password
- **WHEN** that user submits the correct password
- **THEN** the response is 401 with "This account is disabled." and no session is created

#### Scenario: Enabled by default
- **GIVEN** a user seeded without `disabled`
- **WHEN** that user submits the correct password
- **THEN** the user is signed in

#### Scenario: Admin cannot be disabled from the file
- **WHEN** the admin block contains `"disabled": true`
- **THEN** loading fails naming the unknown field

### Requirement: One JSON file, or memory only
With on-disk storage the system SHALL keep all users, clients and service providers in `store.json` in the data directory, creating the directory and a valid empty file on first start, and SHALL read them back on the next start. With `in_memory` the system MUST NOT read or write the data directory.

#### Scenario: State survives a reopen
- **GIVEN** users, clients and service providers were created, changed and deleted
- **WHEN** the store is reopened from the same directory
- **THEN** it holds exactly the same data

#### Scenario: First start
- **WHEN** the store is opened in a directory that does not exist
- **THEN** the directory and a valid, empty `store.json` are created

#### Scenario: Existing and hand-written files
- **WHEN** a `store.json` with missing or null sections, or one written by hand, is opened
- **THEN** it is read as it is and the missing sections are empty

#### Scenario: In memory
- **WHEN** the server starts with `in_memory` and a data directory that holds unusable files
- **THEN** it starts, and nothing in the directory is read or written

### Requirement: A damaged store is never overwritten
When `store.json` exists and cannot be read or parsed, opening MUST fail and MUST leave the file as it is.

#### Scenario: Corrupt file
- **WHEN** `store.json` is not valid JSON
- **THEN** opening fails and the file is unchanged

#### Scenario: Unreadable path
- **WHEN** the store path is a directory, or the data directory's parent is a regular file
- **THEN** opening fails

### Requirement: Writes are atomic
Every change SHALL be written to a temporary file and moved into place, so that `store.json` always holds a complete document. When a write fails, the change MUST be reported as failed, and the previous file MUST remain intact.

#### Scenario: Write fails
- **WHEN** the temporary file cannot be written, the move fails, or the directory is gone and cannot be recreated
- **THEN** the change returns an error and `store.json` still holds the previous state

#### Scenario: Directory removed while running
- **WHEN** the data directory was removed and can be recreated
- **THEN** the next change recreates it and succeeds

### Requirement: A failed change leaves no trace
When a change cannot be saved, the store in memory MUST be left as it was before the change, so that what the running server uses and what is on disk never differ. This applies to creating, updating, renaming and deleting users, clients and service providers. A value that cannot be stored MUST be refused before anything changes, with on-disk and with memory-only storage. A failed change MUST NOT return an entry, and it MUST NOT prevent later changes from succeeding.

#### Scenario: Failed change is not visible
- **GIVEN** a store whose file cannot be written
- **WHEN** a user, a client or a service provider is created and the write fails
- **THEN** the change returns an error and no entry, and the entry does not exist in the running store

#### Scenario: Failed update keeps the old value
- **GIVEN** a store whose file cannot be written
- **WHEN** an existing user, client or service provider is changed and the write fails
- **THEN** reading it back gives the value from before the change

#### Scenario: Failed delete keeps the entry
- **GIVEN** a store whose file cannot be written
- **WHEN** a user, client or service provider is deleted and the write fails
- **THEN** it still exists in the running store

#### Scenario: Failed rename of a service provider
- **GIVEN** a store whose file cannot be written
- **WHEN** a service provider's entity ID is changed and the write fails
- **THEN** it is still found under the old entity ID and not under the new one

#### Scenario: Recovery without a restart
- **GIVEN** changes failed because the file could not be written
- **WHEN** writing works again and the same changes are made
- **THEN** they succeed, and the file holds exactly what the running store holds

#### Scenario: Value that cannot be stored
- **WHEN** a user is saved with a claim that has no JSON form
- **THEN** the save fails, the user is unchanged, the file is unchanged, and later, unrelated changes still succeed

#### Scenario: Value that cannot be stored, in memory
- **GIVEN** a memory-only store
- **WHEN** a user is created or saved with a claim that has no JSON form
- **THEN** the change fails and every stored user still reads back complete

#### Scenario: Admin UI reports a failed save
- **GIVEN** a server with on-disk storage whose store file cannot be written
- **WHEN** an administrator creates a user
- **THEN** the response is 400 with an error, the user is not in the user list and cannot sign in, and creating the same user succeeds once the file can be written again

### Requirement: Uniqueness and protected entries
Usernames MUST be unique regardless of letter case and MUST NOT be blank. Client IDs and service provider entity IDs MUST be unique and non-blank. The config-managed admin MUST NOT be deletable. Lists SHALL be returned in a stable, sorted order, and values handed out or taken in MUST be copies, so callers cannot change stored data by accident.

#### Scenario: User rules
- **WHEN** a user is created or renamed to a taken username in another letter case, or to a blank one
- **THEN** the change fails

#### Scenario: Client rules
- **WHEN** a client is created with a taken or blank ID, or updated when it does not exist
- **THEN** the change fails

#### Scenario: Service provider rules
- **WHEN** a service provider is created with a taken or blank entity ID, or renamed onto another one
- **THEN** the change fails

#### Scenario: Managed admin
- **WHEN** the config-managed admin is deleted
- **THEN** the deletion fails, also after a reopen

#### Scenario: Copies
- **WHEN** a caller changes a value it got from the store, or one it passed in, without saving
- **THEN** the stored value is unchanged

#### Scenario: Concurrent use
- **WHEN** many readers and writers use the store at once
- **THEN** no data race occurs and the file stays valid

### Requirement: Passwords are stored as salted PBKDF2 hashes
The system SHALL store passwords as PBKDF2-HMAC-SHA256 with a random salt and the iteration count recorded in the hash. A malformed stored hash MUST never match. A lookup for an unknown user SHALL cost about as much as a real check.

#### Scenario: Hash format
- **WHEN** a password is hashed twice
- **THEN** both hashes have the documented format and verify, and they differ

#### Scenario: Known answer
- **WHEN** a hash computed by an independent PBKDF2 implementation is checked
- **THEN** the right password matches and near misses do not

#### Scenario: Malformed hash
- **WHEN** a stored hash has a wrong prefix, field count, iteration count or encoding
- **THEN** no password matches it

#### Scenario: Dummy check
- **WHEN** a password is checked for a user that does not exist
- **THEN** a real hash computation is performed and never matches

### Requirement: An action is reported as done only when it was saved
An account or admin action that changes stored data MUST NOT be reported as done when the change could not be saved. The response SHALL be an error page with status 500, and the stored data SHALL be as it was before.

#### Scenario: Action saved
- **GIVEN** storage can be written
- **WHEN** a user turns off their authenticator app
- **THEN** the browser is redirected to `/account?msg=totp-off` and the user has no authenticator app

#### Scenario: Account action that cannot be saved
- **GIVEN** the store file cannot be written
- **WHEN** a user turns off their authenticator app, or removes one of their passkeys
- **THEN** the response is 500, and the authenticator app and the passkey are still there

#### Scenario: Admin action that cannot be saved
- **GIVEN** the store file cannot be written
- **WHEN** an administrator deletes a client, deletes a service provider, rotates a client secret, or removes a user's passkey
- **THEN** each response is 500, the client and the service provider still exist, the old secret still authenticates, and the passkey is still there

### Requirement: Security headers on every response
Every response, including errors, JSON and static files, MUST carry `Content-Security-Policy` with `script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'` and no `unsafe-inline`, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. The one exception is the Auth0 profile's web-message page, whose `frame-ancestors` names exactly its target origin and which has no `X-Frame-Options`.

#### Scenario: Headers present
- **WHEN** a page, a JSON endpoint, a static file and an unknown path are requested
- **THEN** each response carries all four headers

#### Scenario: Web-message page framable by its target only
- **GIVEN** the Auth0 profile, client `spa` with redirect URI `https://app.test/callback` and `allowed_origins` `https://app.test`, and a browser with a session
- **WHEN** `/authorize` gets a `prompt=none` request for `spa` with `response_mode=web_message`, and then the same request with `response_mode=form_post`
- **THEN** the first response's `Content-Security-Policy` has `frame-ancestors https://app.test`, `script-src 'self'` and `style-src 'self'` and no `unsafe-inline`, it has `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` and no `X-Frame-Options`; the second carries `frame-ancestors 'none'` and `X-Frame-Options: DENY`

### Requirement: Pages work under the content security policy
HTML pages MUST NOT contain inline scripts, inline styles or inline event handlers, and MUST be served with `Cache-Control: no-store`. Values that come from requests or from stored data MUST be escaped.

#### Scenario: No inline code
- **WHEN** the login page is requested
- **THEN** it has no inline script, style or event handler and is not cacheable

#### Scenario: Reflected value
- **WHEN** a request parameter containing a script tag is shown in an error page
- **THEN** it appears escaped

### Requirement: Static assets
The system SHALL serve its embedded scripts and styles under `/static/` with the right content types. Templates and other embedded files MUST NOT be reachable there.

#### Scenario: Assets served
- **WHEN** `/static/app.js` and `/static/app.css` are requested
- **THEN** they are served as JavaScript and CSS

#### Scenario: Path outside static
- **WHEN** a request tries to reach a template through `/static/../`
- **THEN** it is not served

### Requirement: Request size limit
Request bodies MUST be limited to 1 MiB, except snapshot uploads and user imports, which MUST be limited to 8 MiB. A larger body MUST be refused with the endpoint's normal error.

#### Scenario: Oversized body
- **WHEN** a token request with a body over 1 MiB is sent
- **THEN** the response is 400 `invalid_request`

#### Scenario: Larger uploads
- **WHEN** a user import of 3 MiB is sent to `POST /test/users/import`
- **THEN** it is read, and one over 8 MiB is refused with 400

### Requirement: Failures do not leak or crash
A panic while handling a request MUST produce a 500 response that does not include the panic text, with the security headers, and the server MUST keep running. A missing template MUST produce a 500.

#### Scenario: Handler panics
- **WHEN** a handler panics
- **THEN** the response is 500, without the panic message and with the security headers

#### Scenario: Missing template
- **WHEN** a page whose template does not exist is rendered
- **THEN** the response is 500

### Requirement: The test API is off unless a key is configured
The endpoints under `/test/` SHALL exist only when `test_mode.api_key` is set, and MUST answer 404 otherwise. A configured key MUST be at least 16 characters, or loading fails naming the setting. Requests MUST carry `Authorization: Bearer <api_key>` (except a browser sign-in link and the OpenAPI description); a missing or wrong key MUST get 401 and change nothing. The key SHALL be compared in constant time, and the server SHALL log a warning at start when the API is on.

#### Scenario: API off
- **GIVEN** no `test_mode.api_key`
- **WHEN** a client posts to `/test/reset` or `/test/token`
- **THEN** the response is 404

#### Scenario: Wrong or missing key
- **GIVEN** an API key is configured
- **WHEN** a client posts to `/test/reset` without an `Authorization` header, with another key, or with the key as a cookie
- **THEN** the response is 401 and existing sessions still work

#### Scenario: Short key
- **WHEN** `test_mode.api_key` is 15 characters long
- **THEN** loading fails naming `test_mode.api_key`

### Requirement: Reset returns to the configured state
`POST /test/reset` with the key SHALL answer 204 after replacing all users, clients and service providers with those in the configuration file, created as on a first start, and dropping every session, sign-in flow, authorization code, refresh token, pending request and logout state, also from the sessions file. The signing key SHALL stay. If the new state cannot be saved, the response MUST be 500 and the stored entries MUST be unchanged.

#### Scenario: Reset
- **GIVEN** a signed-in browser, a refresh token, a user created and a seeded client edited in the admin UI, and a passkey on a seeded user
- **WHEN** the test API resets
- **THEN** the browser is signed out, the refresh token is refused, the created user is gone, the client has its configured values, the passkey is gone, and seeded users with a fixed `id` keep it

#### Scenario: Key stays
- **WHEN** a token is issued, the test API resets, and the token is sent to userinfo
- **THEN** the token is accepted

#### Scenario: Reset that cannot be saved
- **GIVEN** an on-disk store that cannot be written and a user created at runtime
- **WHEN** the test API resets
- **THEN** the response is 500 and the created user still exists

#### Scenario: Reset with persistence
- **GIVEN** persistence on, the test API on, and a signed-in browser with a refresh token
- **WHEN** the test API resets and the server then restarts
- **THEN** the browser is not signed in and the refresh token is refused

### Requirement: Tokens without a sign-in
`POST /test/token` with the key and a JSON body with `client_id`, `username`, and optional `scope` (default `openid`), `amr` (default `["pwd"]`, from `pwd`, `otp`, `hwk`, `user`) and `nonce` SHALL return the token endpoint's response for a sign-in with those methods, with the client fault, and with a refresh token when `scope` includes `offline_access`. An unknown client or user MUST be 404; a disabled user, an unknown `amr` value or a malformed body 400.

#### Scenario: Token for a user
- **WHEN** the test API is asked for client `web`, user `alice` and scope `openid profile offline_access`
- **THEN** the response has an ID token for `alice` with `aud` `web`, `amr` `["pwd"]` and `acr` `1fa`, an access token userinfo accepts, and a refresh token the token endpoint accepts for `web`

#### Scenario: Default scope has no refresh token
- **WHEN** the test API is asked for client `web` and user `alice` without a `scope`
- **THEN** the response has `scope` `openid`, an ID token and an access token, and no `refresh_token`

#### Scenario: MFA token
- **WHEN** the test API is asked for `amr` `["pwd","otp"]`
- **THEN** the ID token has `amr` `["pwd","otp","mfa"]` and `acr` `mfa`

#### Scenario: Client fault applies
- **GIVEN** client `web` has the fault `expired`
- **WHEN** the test API issues tokens for it
- **THEN** the ID token's `exp` is in the past

#### Scenario: Refused requests
- **WHEN** the test API is asked for an unknown client, an unknown user, a disabled user, `amr` `["sms"]`, or a body that is not JSON
- **THEN** the responses are 404, 404, 400, 400 and 400, and no token is issued

### Requirement: Provisioning through the test API
With the key, `POST /test/provisioning/{target}/sync` SHALL run a full sync (a restart with body `{"restart":true}`), `POST /test/provisioning/{target}/users/{username}` SHALL provision one user on demand and `DELETE` on the same path SHALL deprovision one user on demand. Each SHALL answer 200 after the requests were sent, with a JSON summary of succeeded and failed requests. An unknown target or user MUST be 404, and a switched-off target 409, sending nothing.

#### Scenario: Sync through the test API
- **GIVEN** target `app` and users not yet provisioned
- **WHEN** the test API is asked to sync `app`
- **THEN** the response is 200 with `succeeded` greater than 0 and `failed` 0, and the users are in the app

#### Scenario: Deprovision through the test API
- **GIVEN** `alice` provisioned to target `app`
- **WHEN** the test API sends `DELETE /test/provisioning/app/users/alice`
- **THEN** the response is 200 with `failed` 0, the app has deactivated `alice`, and `alice` is unchanged in IdPify

#### Scenario: Unknown target or user
- **WHEN** the test API is asked to sync target `nope`, or to provision user `nobody` to `app`
- **THEN** the responses are 404 and the app receives no request

#### Scenario: Without the key
- **WHEN** a client posts to `/test/provisioning/app/sync` without the key
- **THEN** the response is 401 and the app receives no request

### Requirement: A target is switched through the test API
With the key, `PATCH /test/provisioning/{target}` with `{"enabled": true|false}` SHALL switch a target on or off, saved like a change in the admin UI, and send nothing.

#### Scenario: Switching a target through the test API
- **WHEN** the test API sends `PATCH /test/provisioning/app` with `{"enabled": false}`, then asks to sync `app`
- **THEN** the first response is 200 and the second 409, and the app receives no request

### Requirement: The provisioning log through the test API
With the key, `GET /test/provisioning/{target}/log` SHALL return the target's log as JSON, newest first, each entry with a sequence number, time, trigger, method, path, request body, status, response excerpt and error. `?after=<n>` SHALL return only entries with a higher sequence number. An unknown target MUST be 404.

#### Scenario: Log read by a test
- **GIVEN** `alice` was provisioned to `app`
- **WHEN** the test API log for `app` is read
- **THEN** it contains the `POST /Users` entry with `alice`'s body and status 201, and no entry contains the target's token

#### Scenario: Only new entries
- **GIVEN** a log whose newest entry has sequence number 7
- **WHEN** a user is changed and the log is read with `?after=7`
- **THEN** only the entries for that change are returned

#### Scenario: Unknown target log
- **WHEN** the log of target `nope` is read
- **THEN** the response is 404

### Requirement: Users through the test API
With the key, `POST /test/users` SHALL create a user from a JSON body (`username`, `password`, `email`, `name`, `groups`, `claims`, `disabled`, `admin`), `PATCH /test/users/{username}` SHALL change the fields given, and `DELETE /test/users/{username}` SHALL delete the user, each provisioning like the admin UI and answering with the per-target outcome.

#### Scenario: User lifecycle without a browser
- **GIVEN** target `app`
- **WHEN** a test creates `alice` (201), sets `disabled` to `true` (200), and deletes her (200)
- **THEN** after each answer the app has received the matching `POST`, `PATCH` and deprovisioning request, and each answer lists `app` as succeeded

#### Scenario: Refused user requests
- **WHEN** a test creates a user whose username is taken, sends a body that is not JSON or has an unknown field, changes or deletes `nobody`, or deletes the configured admin
- **THEN** the responses are 409, 400, 400, 404, 404 and 400, nothing is saved and the app receives no request

#### Scenario: Created user can sign in
- **WHEN** a test creates `alice` with password `pw-123456`
- **THEN** `alice` can sign in with that password

### Requirement: Revoking a user's sessions through the test API
With the key, `POST /test/users/{username}/revoke-sessions` SHALL do what the administrator's "Revoke all sessions" does, for all of the user's sessions, and answer 200 JSON with the user's `id` and `username`, the counts `sessions`, `refresh_tokens` and `access_tokens`, and `backchannel` and `soap` objects listing the `confirmed` and `unconfirmed` recipients. The body MUST be empty or an empty JSON object.

#### Scenario: Sessions revoked without a browser
- **GIVEN** the test API on, `alice` signed in to `web`, which has a back-channel logout URI, and holding one refresh token of `web`
- **WHEN** a test posts `/test/users/alice/revoke-sessions` with the key
- **THEN** the response is 200 with `sessions` 1, `refresh_tokens` 1, `access_tokens` 0 and `web`'s name under `backchannel.confirmed`, `alice`'s browser is signed out and the refresh token gets 400 `invalid_grant`

#### Scenario: Nothing to revoke
- **GIVEN** the test API on and `bob` with no session and no token
- **WHEN** a test revokes `bob`'s sessions
- **THEN** the response is 200 with every count 0 and empty `confirmed` and `unconfirmed` arrays

#### Scenario: Missing or wrong key
- **GIVEN** the test API on and `alice` signed in
- **WHEN** a test posts `/test/users/alice/revoke-sessions` without `Authorization` or with another key
- **THEN** the response is 401 and `alice` stays signed in

#### Scenario: Refused requests
- **WHEN** a test revokes the sessions of `nobody`, or of `alice` with the body `{"all": true}`
- **THEN** the responses are 404 and 400, and nothing ends

#### Scenario: API off
- **GIVEN** no `test_mode.api_key`
- **WHEN** a client posts `/test/users/alice/revoke-sessions`
- **THEN** the response is 404

### Requirement: Clients through the test API
With the key, `PATCH /test/clients/{client_id}` SHALL change the settings given of a stored client, using the configuration file's member names, with the admin form's checks; a refused change SHALL save nothing. The client's type and credentials SHALL NOT be changeable there. `/test/reset` SHALL restore the configured clients.

#### Scenario: Fault switched per test
- **GIVEN** client `app` without a fault
- **WHEN** a test sends `{"fault": "expired"}` to `PATCH /test/clients/app`
- **THEN** the answer is 204 and the next ID token for `app` is expired

#### Scenario: Refused client changes
- **WHEN** a test sends an unknown fault, an invalid allowed origin, a member that is not a setting (`client_secret`), a body that is not JSON, or changes client `nosuch`
- **THEN** the answers are 400, 400, 400, 400 and 404, and the client is unchanged

#### Scenario: Reset restores the client
- **GIVEN** a test set `app`'s fault to `expired`
- **WHEN** `/test/reset` is called
- **THEN** the next ID token for `app` is valid

#### Scenario: Without the key
- **WHEN** `PATCH /test/clients/app` is called without the test API key
- **THEN** the answer is 401 and the client is unchanged

### Requirement: The test clock moves IdPify's time
`GET /test/clock` SHALL answer 200 with IdPify's time (`now`) and its move (`offset`, `offset_seconds`). `POST /test/clock` with `{"advance": "<duration>"}` SHALL move it forward, adding to earlier moves, and answer like `GET`. `DELETE /test/clock`, `/test/reset` and a restart SHALL return it to real time. An `advance` that is missing, not positive, unreadable or over 87600 hours, or another member, MUST be 400 and change nothing.

#### Scenario: Clock moved forward
- **GIVEN** the test API is on
- **WHEN** the test API posts `{"advance": "1h"}` and then `{"advance": "30m"}` to `/test/clock`
- **THEN** both answers are 200, the second has `offset_seconds` `5400` and a `now` at least 90 minutes after the real time, and `GET /test/clock` gives the same offset

#### Scenario: Refused moves
- **WHEN** the test API posts `{}`, `{"advance": "0s"}`, `{"advance": "-1h"}`, `{"advance": "soon"}`, `{"advance": "87601h"}` and `{"advance": "1h", "to": "x"}` to `/test/clock`
- **THEN** each answer is 400 and `GET /test/clock` has `offset_seconds` `0`

#### Scenario: Back to real time
- **GIVEN** the clock was moved by `1h`
- **WHEN** the test API deletes `/test/clock`, moves it again, and then resets
- **THEN** after the delete and after the reset `GET /test/clock` has `offset_seconds` `0`

#### Scenario: Clock needs the key
- **WHEN** a client posts `{"advance": "1h"}` to `/test/clock` without the key
- **THEN** the response is 401 and the clock is not moved

### Requirement: What IdPify holds expires by the test clock
Everything IdPify keeps with a lifetime SHALL expire by the moved clock: sessions, sign-ins in progress, authorization codes, refresh tokens, device codes, CIBA requests, pushed requests and opaque access tokens; its own JWTs at userinfo, introspection and wherever it reads them back; account lockouts and rate-limit windows; and the key rotation schedule.

#### Scenario: Code expired by the clock
- **GIVEN** a code issued to `web` for `alice`
- **WHEN** the clock is moved by `10m` and `web` redeems the code
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Session expired by the clock
- **GIVEN** a browser signed in as `alice`, with the default session lifetime of 8 hours
- **WHEN** the clock is moved by `9h` and the browser opens `/account`
- **THEN** the browser is sent to sign in

#### Scenario: Access token expired by the clock
- **GIVEN** an access token for `alice` from `web`, with the default lifetime of 1 hour
- **WHEN** the clock is moved by `2h` and the token is sent to userinfo and to introspection
- **THEN** userinfo answers 401 and introspection `{"active": false}`, while the same calls before the move succeed

#### Scenario: Refresh token expired by the clock
- **GIVEN** a refresh token for `alice` from `web`, with the default lifetime of 24 hours
- **WHEN** the clock is moved by `25h` and `web` uses the refresh token
- **THEN** the response is 400 `invalid_grant`

#### Scenario: Lockout ended by the clock
- **GIVEN** lockout after 2 wrong passwords for `1m`, and `alice` locked
- **WHEN** the clock is moved by `2m` and `alice` signs in with her password
- **THEN** the sign-in succeeds

#### Scenario: Scheduled rotation by the clock
- **GIVEN** `signing.rotation` every `24h`
- **WHEN** the clock is moved by `25h` and the rotation runs
- **THEN** the key set has a new current key and the old one as previous

### Requirement: New tokens and messages carry the test clock's time
The times IdPify writes SHALL be the moved clock's: `iat`, `exp`, `nbf` and `auth_time` of ID, access, logout and authorization-response tokens, the instants of SAML responses and logout messages, and the times stored with users. TOTP codes SHALL be checked against the moved clock.

#### Scenario: ID token issued at the moved time
- **GIVEN** the clock moved by `2h`
- **WHEN** `alice` signs in to `web` and the code is redeemed
- **THEN** the ID token's `iat` and `auth_time` are at least 2 hours after the real time

#### Scenario: SAML response at the moved time
- **GIVEN** the clock moved by `2h`
- **WHEN** `alice` signs in to a SAML service provider
- **THEN** the Response's `IssueInstant` and the assertion's `NotOnOrAfter` are at least 2 hours after the real time

#### Scenario: TOTP by the moved clock
- **GIVEN** `alice` with TOTP and the clock moved by `1h`
- **WHEN** `alice` enters the code for the real time, and then the code for the moved time
- **THEN** the first is refused and the second accepted

### Requirement: Apps' own JWTs are checked against real time
JWTs and messages an app makes with its own clock SHALL be checked against real time whatever the test clock says: client assertions, request objects, signed CIBA requests, software statements, DPoP proofs and the `NotOnOrAfter` of a service provider's LogoutRequest.

#### Scenario: Client assertion with a moved clock
- **GIVEN** a `private_key_jwt` client and the clock moved by `1h`
- **WHEN** the client authenticates with an assertion whose `iat` is the real time and `exp` 5 minutes later
- **THEN** the token endpoint accepts it

#### Scenario: DPoP proof with a moved clock
- **GIVEN** the clock moved by `1h`
- **WHEN** a client sends a DPoP proof whose `iat` is the real time
- **THEN** the token endpoint accepts the proof

#### Scenario: Expired client assertion with a moved clock
- **GIVEN** the clock moved by `1h`
- **WHEN** the client authenticates with an assertion whose `exp` is 1 minute before the real time
- **THEN** the response is 401 `invalid_client`

### Requirement: Client certificates
With `tls.client_certificates`, the server SHALL ask every TLS client for a certificate on its HTTPS port and accept a handshake without one. `tls.client_ca` SHALL name a PEM file of CA certificates that `tls_client_auth` certificates chain to. Loading MUST fail when `tls.client_certificates` is set without TLS, when `tls.client_ca` is set without `tls.client_certificates`, or when the CA file holds no certificate.

#### Scenario: Certificate asked for, not required
- **GIVEN** the server runs with `tls.self_signed` and `tls.client_certificates`
- **WHEN** a TLS client connects, once with a certificate and once without
- **THEN** the server asks for a certificate in the handshake, and both connections are served

#### Scenario: Client certificates without TLS
- **WHEN** the configuration sets `tls.client_certificates` and neither `tls.cert` nor `tls.self_signed`
- **THEN** loading fails naming `tls.client_certificates` and the TLS settings it needs

#### Scenario: CA file without certificates
- **WHEN** the configuration sets `tls.client_certificates` and a `tls.client_ca` file that holds no PEM certificate
- **THEN** the server does not start and the error names `tls.client_ca`

#### Scenario: CA file without client certificates
- **WHEN** the configuration sets `tls.client_ca` without `tls.client_certificates`
- **THEN** loading fails naming both settings

### Requirement: Browser sign-in without the sign-in pages
With the key, `POST /test/users/{username}/sign-in` and a JSON body with optional `amr` (from `pwd`, `otp`, `hwk`, `user`; default `["pwd"]`) and `return_to` (a local path; default `/account`) SHALL answer 200 with a one-time `url` and `expires_in` 60. Opening the URL in a browser, without the key, SHALL create a normal session for the user with those methods (adding `mfa` as the sign-in pages do), set the session cookie and redirect with 303 to `return_to`.

#### Scenario: Sign-in link
- **GIVEN** the test API is on
- **WHEN** the test API is asked for a sign-in link for `alice` and a browser opens it
- **THEN** the browser is redirected to `/account`, which shows `alice` signed in, and the session list has one session for `alice`

#### Scenario: Link returns to the app's authorization request
- **GIVEN** a sign-in link for `alice` with `return_to` set to an authorization request of client `web`
- **WHEN** a browser opens the link and follows the redirects
- **THEN** it arrives at `web`'s redirect URI with a code, without seeing the sign-in page, and the ID token for that code has `sub` of `alice`, `amr` `["pwd"]` and a `sid`

#### Scenario: MFA link
- **GIVEN** a sign-in link for `alice` with `amr` `["pwd","otp"]`, and client `web` with MFA required
- **WHEN** a browser opens the link and then `web`'s authorization request
- **THEN** no second-factor page is shown, and the ID token has `amr` `["pwd","otp","mfa"]` and `acr` `mfa`

#### Scenario: Refused link requests
- **WHEN** the test API is asked for a sign-in link for an unknown user, a disabled user, `amr` `["sms"]`, `return_to` `https://evil.test/`, `return_to` `//evil.test/`, a body that is not JSON, or without the key
- **THEN** the responses are 404, 400, 400, 400, 400, 400 and 401, and no link is made

### Requirement: A sign-in link works once and briefly
A sign-in link SHALL work only once and only for 60 seconds on IdPify's clock. A used, unknown or expired link, and a link whose user was disabled or deleted meanwhile, MUST be answered with a 400 page that says to ask the test API for a new link, and MUST NOT set a session cookie. The answer MUST carry `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. `/test/reset` SHALL forget every unused link. Without `test_mode.api_key` the link path MUST answer 404.

#### Scenario: Link used twice
- **GIVEN** a sign-in link that one browser has opened
- **WHEN** a second browser opens the same link
- **THEN** the response is 400 and the second browser has no session

#### Scenario: Expired link
- **GIVEN** a sign-in link for `alice`
- **WHEN** the test clock moves 61 seconds forward and a browser opens the link
- **THEN** the response is 400 and the browser has no session

#### Scenario: User disabled before the link is used
- **GIVEN** a sign-in link for `alice`
- **WHEN** `alice` is disabled through the test API and a browser opens the link
- **THEN** the response is 400 and the browser has no session

#### Scenario: Reset forgets links
- **GIVEN** a sign-in link for `alice`
- **WHEN** the test API resets and a browser opens the link
- **THEN** the response is 400

#### Scenario: Link path without the test API
- **GIVEN** no `test_mode.api_key`
- **WHEN** a browser opens `/test/sign-in/anything`
- **THEN** the response is 404

### Requirement: A link's session is a normal session
A session made by a sign-in link SHALL behave as one made on the sign-in pages: its apps get `sid`, sign-out ends it and notifies apps, and revoking the user's sessions ends it.

#### Scenario: Sign-out ends a link's session
- **GIVEN** a browser signed in by a link that has signed in to client `web` with a back-channel logout URI
- **WHEN** the browser signs out at `/logout`
- **THEN** `web` receives a logout token with the session's `sid`, and `/account` asks the browser to sign in again

#### Scenario: Revocation ends a link's session
- **GIVEN** a browser signed in by a link for `alice`
- **WHEN** the test API revokes `alice`'s sessions
- **THEN** the answer counts one session, and `/account` asks the browser to sign in again

### Requirement: Log level and format
The configuration's `log.level` (`debug`, `info`, `warn`, `error`; default `info`) and `log.format` (`text`, `json`; default `text`) SHALL set the log's level and format. The flags `-log-level` and `-log-format` and the environment variables `IDPIFY_LOG_LEVEL` and `IDPIFY_LOG_FORMAT` SHALL override the file, a flag winning over its variable. A value not accepted MUST stop startup with a message naming the setting, flag or variable and the accepted values.

#### Scenario: Debug level from the file
- **GIVEN** `log.level` `debug`
- **WHEN** IdPify refuses a token request
- **THEN** the log has a line at level DEBUG for it

#### Scenario: JSON format
- **GIVEN** `log.format` `json`
- **WHEN** IdPify starts and answers a request
- **THEN** every log line is one JSON object with `time`, `level` and `msg`

#### Scenario: Variable and flag override the file
- **GIVEN** `log.level` `info` in the file
- **WHEN** IdPify starts with `IDPIFY_LOG_LEVEL=debug`, and again with `IDPIFY_LOG_LEVEL=debug` and `-log-level warn`
- **THEN** the first run logs DEBUG lines, and the second logs no INFO or DEBUG lines

#### Scenario: Refused log settings
- **WHEN** IdPify starts with `log.level` `verbose`, with `-log-format xml`, or with `IDPIFY_LOG_LEVEL=loud`
- **THEN** it exits with an error naming `log.level`, `-log-format` or `IDPIFY_LOG_LEVEL` respectively and the accepted values

### Requirement: Every request has an ID
Every response SHALL carry `X-Request-Id`. An incoming `X-Request-Id` of 1 to 64 characters from `A-Z`, `a-z`, `0-9`, `.`, `_` and `-` SHALL be kept; any other value MUST be replaced by a new ID and MUST NOT appear in the log. Every log line written while handling the request SHALL carry it as `request_id`, and the error page SHALL show it.

#### Scenario: Request ID in the answer and the log
- **WHEN** a client calls discovery
- **THEN** the answer has an `X-Request-Id`, and the request's log line has the same `request_id`

#### Scenario: Incoming request ID kept
- **WHEN** a client sends `X-Request-Id: ci-run-42.step_7`
- **THEN** the answer's `X-Request-Id` and the log's `request_id` are `ci-run-42.step_7`

#### Scenario: Unsafe incoming request ID replaced
- **WHEN** a client sends an `X-Request-Id` of 65 characters, or one with a space and a quote
- **THEN** the answer's `X-Request-Id` is another value, and the log does not contain the sent one

#### Scenario: Error page shows the request ID
- **WHEN** a browser gets the error page for an unknown client at `/authorize`
- **THEN** the page shows the answer's `X-Request-Id`

### Requirement: Refusals are explained at debug level
At level `debug`, IdPify SHALL write one line for each request it refuses: an error answer, an error redirected to the app, an error page, a form shown again with an error, a SAML error response, or any other answer with status 400 or more. The line SHALL give the status, the error code and description when there is one, and the client when the request named one. Below `debug` no such line SHALL be written, and the answer MUST be the same at every level.

#### Scenario: Token refusal explained
- **GIVEN** `log.level` `debug`
- **WHEN** client `web` redeems a code with a wrong PKCE verifier
- **THEN** a DEBUG line has status 400, `error` `invalid_grant`, its description, `client_id` `web` and the answer's `request_id`

#### Scenario: Error redirect explained
- **GIVEN** `log.level` `debug`
- **WHEN** a signed-in browser asks `/authorize` for a scope of an unknown API
- **THEN** a DEBUG line has `error` `invalid_scope` and `client_id` `web`

#### Scenario: Wrong password explained without the password
- **GIVEN** `log.level` `debug`
- **WHEN** a browser signs in with a wrong password
- **THEN** a DEBUG line explains the refusal, and the log does not contain the password

#### Scenario: No refusal lines at info
- **GIVEN** `log.level` `info`
- **WHEN** IdPify refuses a token request
- **THEN** the log has no DEBUG line

### Requirement: Secrets are never logged
Client secrets, passwords, authorization codes, tokens and client assertions MUST NOT appear in the log at any level.

#### Scenario: Secrets never logged
- **GIVEN** `log.level` `debug`
- **WHEN** a client sends a wrong secret, a password grant, a code, a refresh token and a client assertion, and calls userinfo with an access token
- **THEN** none of those values appears in the log

### Requirement: One log line per request
With `log.requests` (default `true`) IdPify SHALL write one line at INFO per request, except for static assets, with the method, path, status, duration, `request_id` and, when the request named a client, `client_id`. The query string MUST NOT be logged. With `log.requests` `false` no such line SHALL be written.

#### Scenario: Request line by default
- **WHEN** client `web` uses the client credentials grant, and a browser calls `/authorize?client_id=web&state=secret-state`
- **THEN** the log has a line for `POST /token` with status 200 and `client_id` `web`, and no line contains `secret-state`

#### Scenario: Request lines switched off
- **GIVEN** `log.requests` `false` and `log.level` `debug`
- **WHEN** IdPify answers a request and refuses another
- **THEN** the log has no request line, and still has the refusal line

### Requirement: Trace context from the request is logged

The IdP SHALL read a W3C Trace Context `traceparent` header on every request. When it is valid (version `00`, a 32-character lower-case hex trace ID and a 16-character lower-case hex parent ID, neither all zeros, and two hex characters of flags), every log line written for that request SHALL carry the trace ID as `trace_id`. An invalid or missing header SHALL be ignored: the request is handled as before and its log lines have no `trace_id`.

#### Scenario: Trace ID in the log

- **GIVEN** the default log settings
- **WHEN** a client requests the discovery document with `traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01`
- **THEN** the answer is 200 and the request line carries `trace_id=4bf92f3577b34da6a3ce929d0e0e4736` and the request's `request_id`

#### Scenario: Invalid traceparent ignored

- **GIVEN** the default log settings
- **WHEN** clients request the discovery document with `traceparent` values of version `ff`, an all-zero trace ID, an all-zero parent ID, upper-case hex, and a trace ID one character short
- **THEN** every answer is 200 and no log line carries `trace_id` or the sent value

### Requirement: Trace context is passed on to outbound calls

Every HTTP call the IdP makes to an app while handling a request with a valid `traceparent` SHALL send `traceparent` with the same trace ID and flags and a new, random, non-zero parent ID, and the request's `tracestate` unchanged when it had one. A call made without a valid incoming `traceparent`, or outside any request, SHALL send neither header. Log lines about those calls SHALL carry the request's `request_id` and `trace_id`.

#### Scenario: Logout calls carry the trace

- **GIVEN** a browser session that signed in to a client with a back-channel logout URI and to an SP with a SOAP logout URL
- **WHEN** the browser signs out with `traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01` and `tracestate: vendor=abc`
- **THEN** the logout token POST and the SOAP LogoutRequest each carry a `traceparent` of the form `00-4bf92f3577b34da6a3ce929d0e0e4736-<16 hex>-01` whose parent ID is neither `00f067aa0ba902b7` nor all zeros, and `tracestate: vendor=abc`

#### Scenario: Provisioning calls carry the trace

- **GIVEN** a provisioning target and the test API
- **WHEN** a user is created through the test API with a `traceparent`
- **THEN** the SCIM request that creates the user carries that trace ID in its `traceparent`

#### Scenario: Fetches carry the trace

- **GIVEN** a `private_key_jwt` client whose keys are at a `jwks_uri`, and a client with a registered `request_uris` entry
- **WHEN** the first client authenticates at the token endpoint and the second sends an authorization request by reference, each with a `traceparent`
- **THEN** the key set fetch and the request object fetch each carry that trace ID in their `traceparent`

#### Scenario: CIBA ping carries the trace

- **GIVEN** a CIBA ping client with a pending request
- **WHEN** the test API approves it with a `traceparent`
- **THEN** the ping to the client's notification endpoint carries that trace ID in its `traceparent`

#### Scenario: No trace without an incoming one

- **GIVEN** a browser session that signed in to a client with a back-channel logout URI
- **WHEN** the browser signs out without a `traceparent`, or with an invalid one
- **THEN** the logout token POST carries neither `traceparent` nor `tracestate`

#### Scenario: Failed delivery logged with the request's IDs

- **GIVEN** a client whose back-channel logout URI answers 500
- **WHEN** its user signs out with a `traceparent`
- **THEN** the log line about the failed delivery carries the sign-out request's `request_id` and the trace ID as `trace_id`

### Requirement: SAML responses through the test API

With a test API key configured, `POST /test/saml/response` SHALL answer with the SAML Response the IdP would send to a configured service provider for a configured user, built as a real SSO answer is (the SP's NameID format, attributes, signing, encryption and fault apply), without a browser and without creating a session. The answer SHALL carry the base64 Response, the ACS URL, the RelayState, the SessionIndex and the NameID.

#### Scenario: SAML response for a service provider

- **GIVEN** the test API key and a service provider with an email NameID format
- **WHEN** a client posts `{"entity_id": <the SP>, "username": "alice"}` with the key
- **THEN** the answer is 200, `acs_url` is the SP's first ACS URL, and the decoded Response has that Destination, no InResponseTo, the SP as Audience, NameID `alice@x.test`, an `amr` attribute `pwd`, the PasswordProtectedTransport authentication context and a SessionIndex equal to `session_index`, and its assertion signature verifies with the IdP's certificate

#### Scenario: SAML response options carried

- **GIVEN** the test API key and a service provider with two ACS URLs
- **WHEN** a client posts with `acs_url` the second one, `in_response_to` `_req1`, `relay_state` `back-to-page`, `session_index` `_idx1` and `amr` `["pwd", "otp"]`
- **THEN** the Response's Destination is the second ACS URL, its InResponseTo is `_req1`, its SessionIndex `_idx1`, its authentication context the REFEDS MFA profile, and the answer's `relay_state` is `back-to-page`

#### Scenario: Service provider settings apply to test responses

- **GIVEN** the test API key, a service provider that asks for encrypted assertions, and another whose fault is `bad_signature`
- **WHEN** a client asks for a Response to each
- **THEN** the first holds an EncryptedAssertion that decrypts with the SP's key to an assertion for alice, and the second's signature does not verify

#### Scenario: No session from a test response

- **GIVEN** the test API key and no sessions
- **WHEN** a client asks for a SAML Response for alice
- **THEN** the IdP holds no session afterwards

#### Scenario: Refused SAML response requests

- **GIVEN** the test API key
- **WHEN** a client asks for a Response for an unknown SP, for an unknown user, for a disabled user, to an ACS URL the SP has not registered, with an unknown `amr`, an `in_response_to` of 257 bytes, a `relay_state` of 8193 bytes, a `session_index` with a line break, or with a body that is not JSON
- **THEN** the unknown SP and user get 404, the others 400, each with an `error_description` naming the problem, and a request without the key gets 401

### Requirement: The test API records events

With a test API key configured, the IdP SHALL record the last 1000 sign-ins, token issues, back-channel logout tokens, SAML LogoutRequests, CIBA requests, provisioning requests and outage uses as events, each with an increasing `id`, `time`, `type`, `user`, `client` and the `request_id` of its request, and never a secret, token or code. Without a test API key nothing SHALL be recorded.

#### Scenario: Sign-in and tokens recorded

- **GIVEN** the test API key
- **WHEN** alice signs in to the client web with her password and the code is redeemed
- **THEN** `GET /test/events` lists a `sign_in` event for alice and web with `amr` `["pwd"]` followed by a `token_issued` event for alice and web with grant `authorization_code`, with increasing IDs and the token request's `request_id`, and no event holds the code or a token

#### Scenario: Logout, SAML, CIBA, provisioning and outage events recorded

- **GIVEN** the test API key, a client with a back-channel logout URI, an SP with a SOAP logout URL, a CIBA client, a provisioning target and an outage on the token endpoint
- **WHEN** a session of both apps ends, a CIBA request is made, a user is created through the test API and a token request meets the outage
- **THEN** the events list `logout_token_sent` (client web, status 200), `saml_logout_sent` (the SP, binding `soap`, confirmed), `ciba_request` (the CIBA client, alice), `provisioning_request` (the target, method `POST`, path `/Users`, status 201) and `outage_used` (endpoint `token`, its mode)

#### Scenario: No events without the test API

- **GIVEN** no test API key
- **WHEN** alice signs in
- **THEN** the IdP holds no events and `/test/events` is not found

### Requirement: Tests wait for events

`GET /test/events` SHALL answer the events after `after` that match `type`, `user` and `client`, with the `next` ID to pass as `after`. With `wait` it SHALL wait until at least one event matches or the wait ends, at most 60 seconds. `GET /test/events/stream` SHALL send the same events as Server-Sent Events, starting after `Last-Event-ID` or `after`. `/test/reset` SHALL empty the buffer without reusing IDs. An answer SHALL say `missed` when events after `after` are no longer held.

#### Scenario: Events filtered

- **GIVEN** events for alice and bob at the clients web and api
- **WHEN** a test asks for `type=token_issued&user=alice&client=web`
- **THEN** only alice's token events at web are listed

#### Scenario: Long poll answers when the event happens

- **GIVEN** a browser session at a client with a back-channel logout URI
- **WHEN** a test asks for `type=logout_token_sent&wait=10s` and the browser then signs out
- **THEN** the answer arrives with the `logout_token_sent` event well before the 10 seconds

#### Scenario: Long poll ends empty

- **GIVEN** the test API key
- **WHEN** a test asks for `type=ciba_request&wait=1s` and nothing happens
- **THEN** after about a second the answer is 200 with no events and `next` unchanged

#### Scenario: Event stream

- **GIVEN** the test API key
- **WHEN** a test opens `/test/events/stream` and alice signs in twice, then opens it again with `Last-Event-ID` the first event's ID
- **THEN** the first stream sends each event with `id`, `event` (the type) and `data` (the event as JSON), and the second starts with the second sign-in's event

#### Scenario: Reset empties the events

- **GIVEN** recorded events up to ID n
- **WHEN** the test API resets the IdP and alice signs in again
- **THEN** the events before the reset are gone and the new event's ID is greater than n

#### Scenario: Missed events reported

- **GIVEN** more events than the buffer holds since ID 1
- **WHEN** a test asks for the events after 1
- **THEN** the answer lists the events still held and says `missed`

#### Scenario: Refused event requests

- **GIVEN** the test API key
- **WHEN** a test asks without the key, with `wait=2m`, with `wait=soon`, with `after=-1` or with an unknown type
- **THEN** the first gets 401 and the others 400, each naming the problem

### Requirement: Export the configuration
An admin SHALL be able to download the running server as a `config.json` from the Export page, and the test API SHALL answer it at `GET /test/config`. The file MUST hold every setting as loaded, the admin block, and the users (without the admin), clients, service providers and provisioning targets as stored, and MUST load as a configuration.

#### Scenario: Export from the admin UI
- **GIVEN** a server where the admin added the user `bob` and the client `shop` in the admin UI
- **WHEN** the admin downloads the export
- **THEN** the answer is a `config.json` attachment with `bob` under `users` and `shop` under `clients`, and it loads as a configuration

#### Scenario: Export through the test API
- **GIVEN** a server with the test API and a user added through `/test/users`
- **WHEN** `GET /test/config` is sent with the test API key
- **THEN** the answer is the configuration with that user, and without the key it is 401

#### Scenario: Export page for admins only
- **GIVEN** a signed-in user who is not an admin
- **WHEN** they open the Export page and the download
- **THEN** both are refused as other admin pages are

### Requirement: Secrets in an export are variables
Without `credentials`, an export MUST write every secret (user passwords, CIBA user codes, client secrets, SCIM tokens, the admin password, the test API key) as a `${NAME}` reference with a distinct name, MUST leave out passkeys and TOTP seeds, and MUST contain no secret value. The Export page SHALL list the variable names.

#### Scenario: No secret in a plain export
- **GIVEN** a server whose every secret setting and seed holds a canary value
- **WHEN** the configuration is exported without credentials
- **THEN** no canary and no password hash appears in the file, and each secret is a `${NAME}` reference

#### Scenario: Variables listed
- **GIVEN** a user `bob` with a password and a client `shop` with a secret
- **WHEN** the admin opens the Export page
- **THEN** the page lists `IDP_USER_BOB_PASSWORD` and `IDP_CLIENT_SHOP_SECRET`, the names the file uses

### Requirement: An export with credentials restores the stored state
With `credentials`, an export SHALL write the stored credentials: each user's `password_hash`, `ciba_user_code_hash`, TOTP seed and passkeys, the admin's `password_hash`, client secrets and SCIM tokens. A server started from that file MUST hold the same users, clients, service providers and provisioning targets, and the same passwords, TOTP seeds and passkeys MUST work.

#### Scenario: Round trip
- **GIVEN** a server with users (one with TOTP and a passkey), clients, service providers and a provisioning target, changed through the admin UI
- **WHEN** it is exported with credentials and a new server starts from the file
- **THEN** the new server's users, clients, service providers and targets equal the old ones, apart from creation and sign-in times

#### Scenario: Credentials work after the round trip
- **GIVEN** a new server started from an export with credentials
- **WHEN** the user signs in with the old password and TOTP code, and with the old passkey
- **THEN** both sign-ins succeed

#### Scenario: Literal text that looks like a variable
- **GIVEN** a user whose name is `Price ${AMOUNT}`
- **WHEN** the configuration is exported and loaded again with `AMOUNT` unset
- **THEN** loading succeeds and the user's name is still `Price ${AMOUNT}`

### Requirement: Seeds with stored credentials
A user seed SHALL accept `password_hash` (the store's PBKDF2 form) instead of `password`, `ciba_user_code_hash` instead of `ciba_user_code`, and `passkeys`; the admin block SHALL accept `password_hash`. A hash the store cannot check, both forms of one secret, or a passkey without a valid public key MUST stop loading with a message naming the entry.

#### Scenario: Seeded password hash
- **GIVEN** a user seed with the `password_hash` of `alice-pass` and no `password`
- **WHEN** the server starts and `alice` signs in with `alice-pass`
- **THEN** the sign-in succeeds

#### Scenario: Seed credential refused
- **GIVEN** a user seed with both `password` and `password_hash`, then one with `password_hash` `plain`
- **WHEN** each configuration is loaded
- **THEN** loading fails naming the user and the field

### Requirement: Save a snapshot
The test API and the admin UI SHALL save the current state under a name: the users (with credentials and consents), clients, SAML providers, provisioning targets, the outages, rate limits and lockout settings in force, and, when asked, the sessions, refresh tokens and opaque access tokens. Saving under an existing name MUST replace that snapshot. At most 20 snapshots MUST be kept.

#### Scenario: Save through the test API
- **GIVEN** a server with the test API where `alice` consented to `web` and an outage is in force
- **WHEN** `POST /test/snapshots` is sent with `{"name": "consented"}`
- **THEN** the answer is 201 with the name, and `GET /test/snapshots` lists `consented`

#### Scenario: Too many snapshots
- **GIVEN** 20 saved snapshots
- **WHEN** a 21st name is saved
- **THEN** the answer is 409 and nothing is saved

#### Scenario: Snapshot name checked
- **WHEN** a snapshot is saved with the name `../x` or an empty name
- **THEN** the answer is 400 naming the rule

### Requirement: Restore a snapshot
Restoring a snapshot SHALL replace the store's users, clients, SAML providers and provisioning targets with the snapshot's, clear every cache as reset does, put the snapshot's outages, rate limits and lockout settings in force, and load its sessions, refresh tokens and opaque access tokens when it has them. It MUST be all or nothing, MUST keep the signing keys, the settings and the test clock, and MUST keep the snapshots.

#### Scenario: State comes back
- **GIVEN** a snapshot saved after `alice` consented to `web` and an outage started, and then `/test/reset`
- **WHEN** the snapshot is restored
- **THEN** `alice` is not asked for consent by `web`, the outage is in force again, and the snapshot is still listed

#### Scenario: Sessions come back
- **GIVEN** a snapshot saved with sessions while a browser was signed in, and then `/test/reset`
- **WHEN** the snapshot is restored
- **THEN** the browser is signed in again, and a refresh token issued before the snapshot works

#### Scenario: Changes after the snapshot are gone
- **GIVEN** a snapshot, and then a user added through the test API and a client's fault changed
- **WHEN** the snapshot is restored
- **THEN** the user is gone and the client has its old fault

#### Scenario: Unknown snapshot
- **WHEN** `POST /test/snapshots/missing/restore` is sent
- **THEN** the answer is 404 and nothing changes

### Requirement: Snapshot files
A snapshot SHALL be a configuration document: the export with credentials, with a `snapshot` block (`version` 1, `name`, `created_at`, and `sessions` when included) and users' `consents`. It MUST be downloadable and uploadable through the test API and the admin UI, an upload MUST be checked as a configuration (and its `snapshot` version) before it is kept, and a server started from a snapshot file MUST load its sessions when it has no persisted sessions file.

#### Scenario: Download and upload
- **GIVEN** a saved snapshot `base` downloaded from `GET /test/snapshots/base`
- **WHEN** it is uploaded as `copy` with `PUT /test/snapshots/copy` and `copy` is restored
- **THEN** the state is that of `base`

#### Scenario: Upload refused
- **WHEN** a document that is not a valid configuration, or one with `snapshot.version` 2, is uploaded
- **THEN** the answer is 400 naming the problem and nothing is kept

#### Scenario: Start from a snapshot file
- **GIVEN** a snapshot file saved with sessions
- **WHEN** a server starts with it as its configuration
- **THEN** the users, consents and sessions of the snapshot are there

### Requirement: Snapshots in the admin UI
The admin UI SHALL have a Snapshots page that lists the snapshots and saves, downloads, uploads, restores and deletes them; restoring and deleting MUST ask for confirmation. The page MUST be for admins only.

#### Scenario: Save and restore from the admin UI
- **GIVEN** a signed-in admin
- **WHEN** they save a snapshot `before`, add a user, and restore `before` from the Snapshots page
- **THEN** the user is gone, and the admin's browser is sent to the sign-in page, as its session ended

#### Scenario: Snapshots page for admins only
- **GIVEN** a signed-in user who is not an admin
- **WHEN** they open the Snapshots page or post to its actions
- **THEN** each is refused as other admin pages are

### Requirement: Consents in seeds
A user seed SHALL accept `consents`, a map from client ID to the granted scopes; seeding MUST store them, and a client ID that is not a configured client MUST stop loading naming the user.

#### Scenario: Seeded consent
- **GIVEN** a user seed with `"consents": {"web": ["openid", "profile"]}` and `web` asking for consent
- **WHEN** the user signs in to `web` for `openid profile`
- **THEN** no consent page is shown

### Requirement: Import users
The test API and the admin UI SHALL import users from JSON (a list of user seeds, or an object with `users`) or CSV. Each user MUST pass the checks of a user seed in the configuration file. An import MUST be all or nothing: an invalid row, a duplicate, or a username or ID already stored refuses the whole import naming the row. At most 10,000 users MUST be imported at once, and each MUST be provisioned as a user created alone is.

#### Scenario: Import JSON through the test API
- **WHEN** `POST /test/users/import` is sent with a JSON list of two user seeds with passwords
- **THEN** the answer is 201 with `created` 2, and both users sign in with their passwords

#### Scenario: Import CSV
- **WHEN** a CSV with the header `username,password,email,groups,claim:department` and two rows is imported
- **THEN** both users exist with their email, the groups split at `;` and the claim `department`

#### Scenario: Import refused as a whole
- **GIVEN** a stored user `alice`
- **WHEN** an import holds `zed` and `alice`, or `zed` with an invalid `mfa`
- **THEN** the answer is 400 or 409 naming the row, and `zed` is not created

#### Scenario: Imported users are provisioned
- **GIVEN** a provisioning target
- **WHEN** two users are imported
- **THEN** both are created on the target

#### Scenario: Import from the admin UI
- **GIVEN** a signed-in admin
- **WHEN** they upload a CSV file on the import page
- **THEN** the users are created and the Users page says how many

### Requirement: CSV columns
A CSV import SHALL have a header row naming its columns: `username`, `password`, `password_hash`, `email`, `name`, `groups` (separated by `;`), `admin`, `mfa`, `disabled`, `id`, `totp_secret`, and `claim:<name>` for a string claim. An unknown column MUST refuse the import, and an empty cell leaves the value unset.

#### Scenario: Unknown CSV column
- **WHEN** a CSV with the header `username,nickname` is imported
- **THEN** the answer is 400 naming `nickname`

### Requirement: Generate users
The test API and the admin UI SHALL create `count` users (1 to 10,000) from a username pattern containing `{n}`, numbered from `start` (default 1) and zero-padded to the width of the largest number, with an optional password, email and name that may contain `{n}`, groups and claims. It MUST be all or nothing like an import, and the users MUST be provisioned.

#### Scenario: Generate through the test API
- **WHEN** `POST /test/users/generate` is sent with `{"count": 120, "username": "load{n}", "password": "pw-{n}", "email": "load{n}@example.test", "groups": ["load"]}`
- **THEN** 120 users `load001` to `load120` exist in group `load`, and `load007` signs in with `pw-007`

#### Scenario: Generation refused
- **WHEN** the pattern has no `{n}`, or `count` is 0 or 10,001, or a generated username exists
- **THEN** the answer is 400 or 409 naming the problem and no user is created

#### Scenario: Generate from the admin UI
- **GIVEN** a signed-in admin
- **WHEN** they generate 5 users on the generate page
- **THEN** the 5 users exist

#### Scenario: Bulk pages for admins only
- **GIVEN** a signed-in user who is not an admin
- **WHEN** they open or post to the import or generate page
- **THEN** each is refused as other admin pages are

### Requirement: Password hashing cost
The configuration SHALL accept `password_hashing.iterations`, from 1,000 to 10,000,000 (default 210,000), as the PBKDF2 cost of every password hash IdPify makes. A value below the default MUST log a warning at start and show a warning on the admin overview. Stored hashes MUST keep verifying with their own cost, and the check for an unknown username MUST use the configured cost.

#### Scenario: Lower cost
- **GIVEN** `password_hashing.iterations` 1000
- **WHEN** the admin and a seeded user are created and a user is imported
- **THEN** their hashes record 1000 iterations, a warning is logged at start and the overview shows it

#### Scenario: Cost out of range
- **WHEN** `password_hashing.iterations` is 999 or 10000001
- **THEN** loading stops with an error naming the setting

#### Scenario: Unknown user check follows the cost
- **GIVEN** `password_hashing.iterations` 1000
- **WHEN** a password is checked for a username that does not exist
- **THEN** the check computes a hash with 1000 iterations

### Requirement: OpenAPI description of the test API
With the test API on, `GET /test/openapi.json` SHALL answer 200, without the key, with the OpenAPI 3.1 document of the repository's documentation (`application/json`), its `servers` naming the issuer. It SHALL describe each test API endpoint's method, path, path parameters, request body, answers and security (the bearer key, or none for the keyless endpoints). Without a test API key the path MUST answer 404 like every test path.

#### Scenario: Description served
- **GIVEN** a test API key and the issuer `http://127.0.0.1:<port>`
- **WHEN** a client gets `/test/openapi.json` without the key
- **THEN** the answer is 200 JSON with `openapi` `3.1.0`, `servers[0].url` the issuer, and an operation for `POST /test/reset` that requires the bearer key

#### Scenario: Description without the test API
- **GIVEN** no test API key
- **WHEN** a client gets `/test/openapi.json`
- **THEN** the answer is 404

### Requirement: The description is kept in step
The description's operations MUST be exactly the test API's endpoints, each MUST have a row in the documentation's test API tables, and its structure MUST follow the OpenAPI rules it relies on. Checks SHALL fail naming the operation that breaks one of these.

#### Scenario: Every endpoint described
- **GIVEN** the test API's endpoints and the description
- **WHEN** they are compared
- **THEN** each endpoint has exactly one operation and each operation names an endpoint: a keyed operation asked without the key gets 401 from a running server, and one that is neither gets the check failing, naming it

#### Scenario: Description and docs agree
- **GIVEN** the description and the test API tables of the documentation
- **WHEN** they are compared
- **THEN** every operation has a table row and every row an operation; a missing one fails the check naming the method and path

#### Scenario: Description well formed
- **GIVEN** the description
- **WHEN** its structure is checked
- **THEN** operation IDs are unique, every `{name}` in a path is a declared path parameter and no other is declared, every `$ref` resolves, every operation has a summary and a success answer, and every keyed operation has a 401 answer; a document breaking one of these fails the check naming the operation

### Requirement: Seeding never takes over a signed-up account
An account made through self sign-up (the Firebase toolkit's `accounts:signUp`) MUST be marked as such. A start whose `admin` block, or a user seed under `seed_mode` `overwrite`, names such an account (in any letter case) MUST stop with an error naming the username; a user seed under `seed_mode` `create` SHALL leave the account unchanged.

#### Scenario: Seed names a signed-up account
- **GIVEN** `taken@example.com` signed up through the Firebase toolkit
- **WHEN** the server starts with an `admin` block named `Taken@Example.com`, or with `seed_mode` `overwrite` and a user seed `taken@example.com` with `admin: true`
- **THEN** the start fails with an error naming `taken@example.com` and self sign-up, while a `create` seed of the same name starts and leaves the account without the admin flag

### Requirement: The store file is synced before it replaces the old one
Every write of the JSON store MUST flush the new file to the disk before renaming it over the old one, so a crash or power loss leaves the old or the new file, never an empty or partial one. A failed flush SHALL count as a failed write: the change is undone and the old file stays.

#### Scenario: The store file is synced before it replaces the old one
- **GIVEN** a store kept in a file
- **WHEN** a user is created, and then another while flushing the file fails
- **THEN** the first write flushes the new file once, before it is in place; the second change fails, is not kept in memory, leaves the file as it was and leaves no temporary file

### Requirement: Finding a user copies only the match
Looking a user up by anything other than its ID or username (an email address, a provider's subject, a login hint) MUST scan the stored users without copying each of them, copy only the users it returns, and return the same user a scan in username order would (the first by username, ignoring case, when several match). Counting users SHALL copy none.

#### Scenario: Finding a user copies only the match
- **GIVEN** a store with 1002 users, two of which share the email `shared@x.test`: `Bob` and `alice`
- **WHEN** the first user with that email, every such user, and the number of users are asked for
- **THEN** the answers are `alice`, then `alice` and `Bob`, and 1002; changing the returned user changes nothing stored, the lookup allocates about as much as one copy, and the count allocates nothing

### Requirement: The OpenAPI description is built on first use
The test API's OpenAPI description MUST be built (parsed, given the issuer as its server and encoded) when `GET /test/openapi.json` is first asked for, once per server, not when the server starts.

#### Scenario: The OpenAPI description is built on first use
- **GIVEN** a server with a test API key
- **WHEN** the handler of `GET /test/openapi.json` is set up, and the description is then asked for
- **THEN** setting up allocates almost nothing, and the answer is 200 with the whole description

### Requirement: An import is provisioned in one run per target
The users of one import or generation MUST be provisioned in one run per target: each new user in turn, then each group they have once with all its new members, so a group is not patched once per user. A transport error MUST stop the run for that target, so an unreachable app costs one timeout for the whole import.

#### Scenario: An import is provisioned in one run per target
- **GIVEN** a target that provisions groups, and an app that answers
- **WHEN** 30 users in the group `load` are generated
- **THEN** the app gets 30 user creations and two group requests (the group's creation, then one change that adds the 30 members)

#### Scenario: An unreachable app costs one timeout per import
- **GIVEN** a target whose app does not answer in time
- **WHEN** 5 users are generated
- **THEN** one creation is sent, the answer reports failed provisioning, and the users are created in IdPify

### Requirement: A provisioning record is changed on its own
Changing what the store records for one user or group of a target MUST copy only that record, so its cost does not grow with the number of records the target has. A change whose save fails SHALL leave the records as they were.

#### Scenario: A provisioning record is changed on its own
- **GIVEN** a target with 2000 recorded users
- **WHEN** one more record is set, then forgotten, and a group record is set
- **THEN** setting it allocates about as much as copying one record, reading gives back what was set with the others kept, and the stored record is a copy of the caller's
