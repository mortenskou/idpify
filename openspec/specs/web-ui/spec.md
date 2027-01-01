# web-ui Specification

## Purpose
The web interface: its design system and page rules, the admin pages for users, clients, service providers and sessions with their access control, and the account self-service pages.

## Requirements

### Requirement: The design system's stylesheets are served from the binary
The system SHALL serve the design system's token and component stylesheets at `/static/ds/tokens.css` and `/static/ds/components.css` with the content of the files in `design-system/`, minus any import from another host. No other file of the design system SHALL be served.

#### Scenario: Stylesheets served
- **WHEN** `/static/ds/tokens.css` and `/static/ds/components.css` are requested
- **THEN** each response is 200 with a CSS content type, the tokens are byte-for-byte the file in `design-system/`, and the components differ from their file only by the removed import

#### Scenario: Remote import removed
- **WHEN** `/static/ds/components.css` is requested
- **THEN** the response contains no `@import` and no URL of another host

#### Scenario: Other design-system files
- **WHEN** `/static/ds/components.js`, `/static/ds/tokens.json` or `/static/ds/README.md` is requested
- **THEN** the response is 404

### Requirement: Pages load the design system and nothing from elsewhere
Every page SHALL load the token stylesheet, then the component stylesheet, then the application stylesheet, all from this server. A page or served asset MUST NOT load a stylesheet, script, font or image from another host, and a page MUST NOT contain inline script or style.

#### Scenario: Stylesheet order
- **WHEN** any page is requested, signed in or not
- **THEN** it links `/static/ds/tokens.css`, `/static/ds/components.css` and `/static/app.css`, in that order

#### Scenario: Nothing from another host
- **WHEN** every page and every served stylesheet and script is inspected
- **THEN** none has a `link`, `script` or `img` pointing at another host, and no stylesheet has an `@import` or a `url()` of another host

#### Scenario: No inline code on any page
- **WHEN** every page is inspected
- **THEN** none contains a `style` attribute, a `style` element, a script without `src`, or an `on…` event attribute

### Requirement: Pages are built from the design system's components
Pages SHALL use the design system's component classes for buttons, fields, cards, tables, badges and alerts. A page MUST NOT show more than one primary button. Styles the application adds MUST use the design tokens for every colour and font.

#### Scenario: Component classes
- **WHEN** the sign-in page, the account page and the admin user list are requested
- **THEN** the sign-in page has labelled `ma-field` inputs and an `ma-btn ma-btn--primary` button, the account page has `ma-card` panels, and the user list is an `ma-table`

#### Scenario: Old classes are gone
- **WHEN** every page is inspected
- **THEN** none uses the former `btn`, `notice`, `tag`, `card` or `tablewrap` classes

#### Scenario: One primary button
- **WHEN** every page is inspected
- **THEN** none has more than one `ma-btn--primary`

#### Scenario: Application styles use tokens only
- **WHEN** `/static/app.css` is requested
- **THEN** it contains no colour literal (hex, `rgb`, `hsl`) and every `font-family` is a token

### Requirement: Signed-in pages share a navigation shell
Signed-in pages SHALL have a sidebar with the product mark, one item per section with an icon, and the signed-in user with a way to sign out. Exactly one item SHALL be marked as the current page. Administration items MUST be shown only to administrators. Pages shown before sign-in SHALL have no sidebar.

#### Scenario: Administrator (pages)
- **WHEN** an administrator opens each section
- **THEN** the sidebar lists the account and the six administration sections (overview, users, OIDC clients, SAML providers, provisioning, sessions), and only the open section's item has `is-active` and `aria-current="page"`

#### Scenario: Ordinary user
- **WHEN** a user who is not an administrator opens the account page
- **THEN** the sidebar lists only the account, and has no link to `/admin`

#### Scenario: Before sign-in
- **WHEN** the sign-in page is requested
- **THEN** it has no sidebar and no sign-out button

### Requirement: Destructive actions ask for confirmation
Every form that deletes, removes, revokes, resets or rotates something SHALL carry a confirmation question, the consequence, and the name of the action for the confirming button. The button on the page MUST NOT be a danger button, and the application script MUST NOT use the browser's own `confirm` or `alert` dialogs.

#### Scenario: Confirmation on every destructive form
- **WHEN** the account page, a user's page, a client's page, a service provider's page and the session list are inspected
- **THEN** every form posting to a path ending in `/delete`, `/revoke`, `/disable`, `/reset-mfa` or `/rotate` has `data-confirm`, `data-confirm-text` and `data-confirm-action`

#### Scenario: No danger button as the first click
- **WHEN** every page is inspected
- **THEN** none contains an `ma-btn--danger` button

#### Scenario: No native dialogs
- **WHEN** `/static/app.js` is requested
- **THEN** it calls neither `confirm(` nor `alert(`

### Requirement: Light and dark themes
Pages SHALL be light by default and dark when `data-theme="dark"` is set on the root element. Every page SHALL load a theme script from this server before its stylesheets, so the theme is applied before the page is drawn. Signed-in pages SHALL offer a button to switch theme.

#### Scenario: Theme script first
- **WHEN** any page is requested
- **THEN** it loads `/static/theme.js` without `defer` or `async`, before the first stylesheet, and that file is served with 200

#### Scenario: Light without script
- **WHEN** any page is requested
- **THEN** the root element carries no `data-theme` attribute in the served HTML

#### Scenario: Theme button
- **WHEN** a signed-in page is requested
- **THEN** it has a button with `data-theme-toggle` and an `aria-label`

### Requirement: Only administrators can use the admin UI
Every page and action under `/admin` MUST require a session whose user is an administrator at the time of the request. A signed-in non-admin MUST get 403. A visitor without a session SHALL be sent to sign in for a GET and get 401 for a POST.

#### Scenario: Non-admin
- **GIVEN** a signed-in user who is not an administrator
- **WHEN** they request any admin page or post any admin action with their own valid CSRF token
- **THEN** the response is 403 and nothing changes

#### Scenario: Admin right removed during a session
- **GIVEN** a signed-in administrator
- **WHEN** another administrator removes their admin right
- **THEN** their next admin request gets 403

#### Scenario: Administrator (admin)
- **WHEN** an administrator opens `/admin`
- **THEN** the response is 200 and shows the OIDC and SAML endpoints and the signing certificate

### Requirement: Admin changes need a CSRF token
Every POST under `/admin` MUST carry the session's CSRF token. A request without it MUST get 403 and change nothing.

#### Scenario: Missing CSRF token (admin)
- **GIVEN** a signed-in administrator
- **WHEN** the browser posts any admin action without the CSRF token
- **THEN** the response is 403 and nothing changes

### Requirement: Creating and editing users
An administrator SHALL be able to create a user and edit its username, email, name, groups, custom claims, password, admin right, disabled state and MFA requirement, and to set a fixed TOTP secret. Usernames MUST be unique regardless of case and MUST NOT be blank. Custom claims MUST be a JSON object and a TOTP secret MUST be valid base32. An invalid form SHALL be shown again with status 400 and nothing saved.

#### Scenario: User created
- **WHEN** an administrator submits a new user with a username, password, groups and claims
- **THEN** the browser is redirected to the new user's page with `msg=created`, and the user can sign in

#### Scenario: User edited
- **WHEN** an administrator changes a user's profile, requires MFA, sets a TOTP secret and sets a new password
- **THEN** the browser is redirected with `msg=saved` and each change is in effect

#### Scenario: Duplicate or blank username
- **WHEN** a user is created or renamed with a username that is taken, in any letter case, or blank
- **THEN** the response is 400 saying the username already exists or is required

#### Scenario: Invalid claims or TOTP secret
- **WHEN** the custom claims are not a JSON object, or the TOTP secret is not base32
- **THEN** the response is 400 and the user is not saved

#### Scenario: Unknown user
- **WHEN** an administrator opens or saves a user ID that does not exist
- **THEN** opening gives 404 and saving gives 400

#### Scenario: Stored data shown
- **WHEN** an administrator opens an existing user
- **THEN** the form shows the stored profile, groups and claims, escaped, and an empty claims box when there are none

### Requirement: Disabling and deleting users
A disabled user MUST NOT be able to sign in. Disabling or deleting a user SHALL end its sessions and opaque access tokens, and its refresh tokens MUST be refused while it is disabled or deleted; whether they work again once it is enabled follows the emulation profile (see oidc-token). Deleting a user SHALL remove it. An administrator MUST NOT be able to delete their own account or remove their own admin right.

#### Scenario: Disabled user
- **WHEN** an administrator disables a user
- **THEN** that user's password sign-in is refused

#### Scenario: User deleted
- **WHEN** an administrator deletes a user
- **THEN** the browser is redirected to `/admin/users?msg=deleted`, the user is gone and its sessions are ended

#### Scenario: Disabled user enabled again
- **GIVEN** no emulation profile and a user with a refresh token, whom an administrator disables
- **WHEN** the administrator enables the user again and the refresh token is used
- **THEN** the response is 400 `invalid_grant`, and the user's password sign-in works

#### Scenario: Deleting yourself or an unknown user
- **WHEN** an administrator deletes their own account, or an ID that does not exist
- **THEN** the response is 400 and nothing is deleted

#### Scenario: Removing your own admin right
- **WHEN** an administrator who is not config-managed saves their own user without the admin right
- **THEN** the response is 400 "You can't remove your own admin access"

### Requirement: The config-managed admin is protected
The config-managed admin's username, admin right, disabled state, MFA requirement and password MUST NOT be changeable in the admin UI, and it MUST NOT be deletable. Its email, name, groups and claims SHALL be editable.

#### Scenario: Password change refused
- **WHEN** an administrator submits a new password for the config-managed admin
- **THEN** the response is 400 saying the password is set in the config file

#### Scenario: Profile edited
- **WHEN** an administrator changes the config-managed admin's profile and tries to change its username and admin right in the same form
- **THEN** the profile is saved and the username and admin right are unchanged

#### Scenario: Delete refused
- **WHEN** another administrator tries to delete the config-managed admin
- **THEN** the response is 400 saying it cannot be deleted

### Requirement: Resetting second factors
An administrator SHALL be able to remove a single passkey from a user, and to reset a user's MFA, which removes the authenticator app and all passkeys. Removing a passkey SHALL be reported as done only when that passkey was removed.

#### Scenario: MFA reset
- **GIVEN** a user with an authenticator app and a passkey
- **WHEN** an administrator resets their MFA
- **THEN** the browser is redirected with `msg=mfa-reset` and the user has neither

#### Scenario: Passkey removed by an administrator
- **WHEN** an administrator removes one of a user's passkeys
- **THEN** the browser is redirected with `msg=passkey-removed` and that passkey is gone

#### Scenario: Passkey or user that does not exist
- **WHEN** an administrator removes a passkey ID the user does not have, or a passkey of a user ID that does not exist
- **THEN** the response is 404 and no user's passkeys change

#### Scenario: Reset for an unknown user
- **WHEN** an administrator resets MFA for an ID that does not exist
- **THEN** the response is 400

### Requirement: Revoking all of a user's sessions
An administrator SHALL be able to revoke all sessions of any existing user, enabled or disabled, from the user's page, after confirming in a dialog. This SHALL end every session of the user, the administrator's own included when it is their user, revoke every refresh token issued to the user for good under every emulation profile, remove the user's opaque access tokens, and report how many of each it ended.

#### Scenario: Sessions and tokens revoked
- **GIVEN** `alice` signed in to `web` in two browsers, holding one refresh token of `web`
- **WHEN** an administrator revokes all of `alice`'s sessions from her user page
- **THEN** the browser is redirected to `/admin/users/{id}?msg=sessions-revoked&sessions=2&refresh=1&access=0`, the page says 2 sessions, 1 refresh token and 0 access tokens were ended, both browsers are signed out and the refresh token gets 400 `invalid_grant`

#### Scenario: Disabled user under a profile that keeps refresh tokens
- **GIVEN** the Entra profile and `alice`, disabled, holding a refresh token of `web`
- **WHEN** an administrator revokes all of her sessions, enables her again, and `web` uses the refresh token
- **THEN** the revocation reports 1 refresh token and the refresh gets 400 `invalid_grant`

#### Scenario: Administrator's own user
- **GIVEN** an administrator signed in in two browsers
- **WHEN** they revoke all sessions of their own user from the first browser
- **THEN** the response is 200 with the signed-out page, and neither browser is signed in any more

#### Scenario: Missing CSRF token (admin users)
- **GIVEN** `alice` signed in to `web`
- **WHEN** an administrator posts the revocation without the CSRF token
- **THEN** the response is 403, `alice` stays signed in and her refresh token still works

#### Scenario: Unknown user
- **WHEN** an administrator revokes the sessions of a user ID that does not exist
- **THEN** the response is 404 and no session ends

#### Scenario: The action asks first (admin users)
- **WHEN** an administrator opens a user's page
- **THEN** it has a secondary "Revoke all sessions" button whose form carries `data-confirm`, `data-confirm-text` and `data-confirm-action`, and the page has one primary button

### Requirement: Creating and editing clients
An administrator SHALL be able to create a client with a `client_id`, name, redirect URIs, post-logout redirect URIs, type, MFA policy, fault and whether it asks users for consent. A client MUST have a unique, non-blank `client_id` and at least one redirect URI, and every URI MUST be absolute and without a fragment. Editing MUST keep the `client_id` and the secret whatever the form sends. An invalid form SHALL be shown again with status 400.

#### Scenario: Confidential client created
- **WHEN** an administrator creates a client that is not public
- **THEN** the browser is redirected to the client's page with `msg=created`, a secret was generated, and the client can authenticate with it

#### Scenario: Invalid client
- **WHEN** the `client_id` is blank or taken, no redirect URI is given, or a redirect or post-logout URI is relative or has a fragment
- **THEN** the response is 400 naming the problem and nothing is saved

#### Scenario: Client edited
- **WHEN** an administrator saves an existing client with a different `client_id` in the form
- **THEN** the changes are saved with `msg=saved` and the `client_id` and secret are unchanged

#### Scenario: Unknown client
- **WHEN** an administrator opens or saves a client that does not exist
- **THEN** the response is 404

#### Scenario: Fault chosen in the UI takes effect
- **WHEN** an administrator sets a fault on a client
- **THEN** the next tokens issued to that client carry the fault

#### Scenario: Consent setting
- **WHEN** an administrator turns on "Ask users for consent" for client `web` and saves
- **THEN** the setting is stored, and the next authorization request for `web` from a user without consent shows the consent page

### Requirement: Client secrets
The system SHALL generate a secret for a confidential client and let an administrator rotate it, after which the old secret MUST stop working. A public client MUST have no secret, and switching a client to public MUST drop its secret.

#### Scenario: Secret rotated
- **WHEN** an administrator rotates a confidential client's secret
- **THEN** the browser is redirected with `msg=rotated`, the new secret authenticates and the old one does not

#### Scenario: Rotation not possible
- **WHEN** rotation is requested for a public client or a client that does not exist
- **THEN** the response is 400

#### Scenario: Switched to public
- **WHEN** a confidential client is saved as public
- **THEN** it has no secret

### Requirement: Deleting clients
An administrator SHALL be able to delete a client, after which requests naming it MUST be refused. A deletion SHALL be reported as done only when a client was deleted.

#### Scenario: Client deleted
- **WHEN** an administrator deletes a client
- **THEN** the browser is redirected to `/admin/clients?msg=deleted` and an authorization request for it is refused

#### Scenario: Unknown client
- **WHEN** an administrator deletes a `client_id` that does not exist
- **THEN** the response is 404 and the other clients are unchanged

### Requirement: Creating and editing service providers
An administrator SHALL be able to create and edit a service provider with every setting the identity provider supports for it. The entity ID MUST be unique and non-blank, at least one ACS URL is required, certificates MUST parse, the logout URL MUST be absolute, and encryption MUST have a usable certificate. An invalid form SHALL be shown again with status 400. The entity ID SHALL be changeable.

#### Scenario: Service provider created
- **WHEN** an administrator submits a complete service provider form
- **THEN** the browser is redirected to its page with `msg=created` and every setting is stored

#### Scenario: Invalid service provider
- **WHEN** the entity ID is blank or taken, no ACS URL is given, a certificate does not parse, the logout URL is relative, or encryption is on without a certificate
- **THEN** the response is 400 naming the problem and nothing is saved

#### Scenario: Entity ID changed
- **WHEN** an administrator saves a service provider with a new entity ID
- **THEN** it is stored under the new entity ID only, with `msg=saved`

#### Scenario: Unknown service provider
- **WHEN** an administrator opens or saves a service provider key that does not exist or cannot be decoded
- **THEN** the response is 404

### Requirement: Importing service provider metadata
When metadata XML is pasted, the system SHALL take the entity ID, ACS URLs, signing certificate, NameID format, logout URL and binding, and a separate encryption certificate from it, and turn on "require signed requests" when the metadata says requests are signed. Metadata that cannot be parsed MUST be refused with status 400.

#### Scenario: Created from metadata
- **WHEN** an administrator pastes valid metadata
- **THEN** the service provider is created with the values from the metadata

#### Scenario: POST-only logout endpoint
- **WHEN** the metadata's only logout endpoint uses HTTP-POST
- **THEN** the logout binding is set to POST

#### Scenario: Invalid metadata
- **WHEN** the pasted metadata is not valid service provider metadata
- **THEN** the response is 400 and nothing is saved

### Requirement: Deleting service providers
An administrator SHALL be able to delete a service provider. A deletion SHALL be reported as done only when a service provider was deleted.

#### Scenario: Service provider deleted
- **WHEN** an administrator deletes a service provider
- **THEN** the browser is redirected to `/admin/sps?msg=deleted` and the service provider is gone

#### Scenario: Deleting an unknown service provider
- **WHEN** an administrator deletes a key that does not exist or cannot be decoded
- **THEN** the response is 404 and the other service providers are unchanged

### Requirement: Listing and revoking sessions
The system SHALL list all active sessions at `/admin/sessions` and let an administrator revoke one by its public handle. The session's secret cookie value MUST NOT appear in the page. A revoked session MUST stop working immediately, and a revocation SHALL be reported as done only when a session was ended. The administrator's own session SHALL NOT be offered for revocation.

#### Scenario: Session list
- **GIVEN** an administrator and another user are signed in
- **WHEN** the administrator opens the session list
- **THEN** it offers to revoke the other user's session and not the administrator's own

#### Scenario: Session revoked
- **WHEN** the administrator revokes the other user's session
- **THEN** the browser is redirected to `/admin/sessions?msg=revoked`, that user is signed out, a POST with their old CSRF token gets 401, and the administrator stays signed in

#### Scenario: Unknown handle
- **WHEN** the administrator revokes a handle that does not exist, such as a session that has already ended
- **THEN** the response is 404 and no session is ended

### Requirement: Account actions need a session and a CSRF token
Every change under `/account` MUST come from a signed-in browser and carry that session's CSRF token, in the `csrf` form field or the `X-CSRF-Token` header. Without a session a POST MUST get 401; with a missing or wrong token it MUST get 403 and change nothing.

#### Scenario: Not signed in
- **WHEN** a client without a session posts to `/account/password`
- **THEN** the response is 401

#### Scenario: Missing or wrong CSRF token
- **GIVEN** a signed-in user
- **WHEN** the browser posts an account change with no CSRF token, or with a wrong one
- **THEN** the response is 403 and nothing changes

### Requirement: Changing the password
The system SHALL change a user's password when the current password is correct, the new one has at least 8 characters, and the confirmation matches. The config-managed admin's password MUST NOT be changeable here.

#### Scenario: Password changed
- **GIVEN** a signed-in user
- **WHEN** they submit their current password and a valid new one twice
- **THEN** the browser is redirected to `/account?msg=password`, the new password signs in and the old one does not

#### Scenario: Wrong current password
- **WHEN** the current password is wrong
- **THEN** the response is 400 "Current password is incorrect" and the password is unchanged

#### Scenario: Too short or not matching
- **WHEN** the new password has fewer than 8 characters, or the confirmation differs
- **THEN** the response is 400 with a message saying which

#### Scenario: Config-managed admin
- **GIVEN** the config-managed admin is signed in
- **WHEN** they try to change their password
- **THEN** the response is 400 saying the password is managed in the config file

### Requirement: Setting up an authenticator app
The system SHALL show a new secret, as text and as a QR code, at `/account/totp`, and enable the authenticator once the user confirms it with a valid code. The confirming code MUST NOT be usable again at sign-in. A user SHALL be able to remove the authenticator.

#### Scenario: Authenticator enabled
- **GIVEN** a signed-in user who opened the setup page
- **WHEN** they submit a valid code for the secret shown
- **THEN** the browser is redirected to `/account?msg=totp-on` and the next sign-in asks for a code

#### Scenario: Invalid code
- **WHEN** the submitted code is wrong
- **THEN** the response is 400 saying the code is not valid, and the authenticator is not enabled

#### Scenario: Confirm before setup
- **WHEN** a code is submitted before the setup page was opened
- **THEN** the browser is redirected to `/account/totp`

#### Scenario: Confirming code replayed at sign-in
- **GIVEN** a user who just enabled the authenticator
- **WHEN** the same code is used for the second factor at the next sign-in
- **THEN** it is refused

#### Scenario: Authenticator removed
- **WHEN** the user disables the authenticator
- **THEN** the browser is redirected to `/account?msg=totp-off` and sign-in no longer asks for a code

### Requirement: Managing passkeys
A signed-in user SHALL be able to register passkeys and remove their own. A registration MUST use a challenge issued to that session, and the challenge MUST be single use. A removal SHALL be reported as done only when one of the user's own passkeys was removed; a user MUST NOT be able to remove another user's passkey.

#### Scenario: Passkey added
- **GIVEN** a signed-in user
- **WHEN** they begin a registration and finish it with a valid credential
- **THEN** the passkey is stored and the response points to `/account?msg=passkey-added`

#### Scenario: Finish without begin, or malformed
- **WHEN** a registration is finished with no challenge outstanding, or with a body that is not the expected JSON
- **THEN** the response is 400 and nothing is stored

#### Scenario: Failed registration uses up the challenge
- **GIVEN** a begun registration
- **WHEN** it is finished with a credential that does not verify
- **THEN** the response is 400 and nothing is stored

#### Scenario: Passkey removed
- **WHEN** a user removes one of their passkeys
- **THEN** the browser is redirected to `/account?msg=passkey-removed` and only that passkey is gone

#### Scenario: Another user's passkey
- **WHEN** a user posts a removal for a passkey ID that belongs to someone else, or that no one has
- **THEN** the response is 404 and every user's passkeys are unchanged

### Requirement: Changing a second factor needs a second factor
When a user already has an authenticator app or a passkey, setting up, confirming, adding or removing either MUST come from a session signed in with two factors. A single-factor session MUST change nothing and be sent through the second-factor step, after which the browser returns to the account page. A user with no second factor SHALL set up the first one without that step, and confirming a new factor SHALL count as using it in that session.

#### Scenario: Single-factor session opens the authenticator setup
- **GIVEN** a user with an authenticator app, signed in with only the password through an app whose MFA policy is `none`
- **WHEN** the browser opens `/account/totp`
- **THEN** the response is a 303 redirect to `/login/mfa`, and after a valid code the browser is redirected to `/account/totp`

#### Scenario: Single-factor session changes a factor
- **GIVEN** a user with an authenticator app and a passkey, signed in with only the password
- **WHEN** the browser confirms a new authenticator secret, removes the authenticator or removes the passkey
- **THEN** the response is a 303 redirect to `/login/mfa` and the user's authenticator secret and passkeys are unchanged

#### Scenario: Single-factor session begins a passkey registration
- **GIVEN** a user with an authenticator app, signed in with only the password
- **WHEN** the browser begins a passkey registration
- **THEN** the response is 403 with a `redirect` member naming `/login/mfa`, and finishing a registration stores nothing

#### Scenario: Two-factor session changes a factor
- **GIVEN** a user with an authenticator app, signed in with the password and a code
- **WHEN** the browser removes the authenticator
- **THEN** the browser is redirected to `/account?msg=totp-off`

#### Scenario: First second factor
- **GIVEN** a user with no authenticator app and no passkey, signed in with the password
- **WHEN** the browser opens `/account/totp` and confirms a valid code
- **THEN** the browser is redirected to `/account?msg=totp-on` without a second-factor step

#### Scenario: New factor counts for the session
- **GIVEN** a user with no second factor, signed in with the password
- **WHEN** they set up the authenticator app and then begin a passkey registration
- **THEN** the registration begins without a second-factor step

### Requirement: Signing out everywhere
A signed-in user SHALL be able to sign out everywhere from the account page, after confirming in a dialog. This SHALL do what an administrator revoking all of the user's sessions does, this browser's session included, and show the signed-out page. When the user has an authenticator app or a passkey, it MUST come from a session signed in with two factors; a single-factor session MUST change nothing and be sent through the second-factor step.

#### Scenario: Signed out everywhere
- **GIVEN** `alice`, with no second factor, signed in to `web` in two browsers and holding a refresh token of `web`
- **WHEN** the first browser signs out everywhere
- **THEN** the response is 200 with the signed-out page, neither browser is signed in, `web`'s back-channel logout URI has received a logout token for each session, and the refresh token gets 400 `invalid_grant`

#### Scenario: Single-factor session with a second factor
- **GIVEN** `bob`, with an authenticator app, signed in with only the password through an app whose MFA policy is `none`, in two browsers
- **WHEN** the first browser signs out everywhere
- **THEN** the response is a 303 redirect to `/login/mfa`, both browsers are still signed in, and after a valid code the browser is redirected to `/account`

#### Scenario: Two-factor session
- **GIVEN** `bob`, with an authenticator app, signed in with the password and a code
- **WHEN** the browser signs out everywhere
- **THEN** the response is 200 with the signed-out page and the browser is no longer signed in

#### Scenario: Missing CSRF token or no session
- **WHEN** a signed-in browser posts the sign-out everywhere without the CSRF token, or a client without a session posts it
- **THEN** the responses are 403 and 401, and every session still works

#### Scenario: The action asks first (account)
- **WHEN** a signed-in user opens `/account`
- **THEN** the "Your sessions" card has a secondary "Sign out everywhere" button whose form carries `data-confirm`, `data-confirm-text` and `data-confirm-action`

### Requirement: Deleting a client ends what it holds
When an administrator deletes a client, the system MUST remove its refresh tokens, opaque access tokens and unredeemed codes for every user and deny its approved device codes and CIBA requests, so none of them works for the client or for a client created later with the same ID.

#### Scenario: A deleted client's tokens end
- **GIVEN** the Google profile and an opaque access token of `web` for `alice`
- **WHEN** an administrator deletes `web`
- **THEN** userinfo refuses the token as `invalid_token`

#### Scenario: A client created again with the same ID
- **GIVEN** a refresh token and an unredeemed code of `web` for `alice`, and a device code of `cli` she approved
- **WHEN** an administrator deletes `web` and `cli`, and clients with the same IDs and settings are created again
- **THEN** the refresh token and the code get 400 `invalid_grant` and the device code is refused

### Requirement: The sign-out button signs out at once
The **Sign out** button of IdPify's signed-in pages SHALL post the session's CSRF token to `/logout`, so it signs out without the confirmation page.

#### Scenario: Sign-out button
- **GIVEN** a signed-in browser on `/account`
- **WHEN** it posts the sign-out form's CSRF token to `/logout`
- **THEN** the browser is signed out
