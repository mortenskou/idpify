# sign-in Specification

## Purpose
How a user signs in: the sign-in attempt and its steps, passwords, TOTP codes and passkeys, the MFA policy per app, user and request, and enrolling a second factor when one is required.

## Requirements

### Requirement: Sign-in attempt is bound to the browser
The system SHALL create a sign-in attempt when the sign-in page is opened without one, and SHALL identify it to the browser with the `idpify_flow` cookie. Every sign-in step that changes state MUST carry the attempt's identifier in the request body, and the system MUST refuse the step when that identifier is missing or differs from the cookie.

#### Scenario: Sign-in page starts an attempt
- **GIVEN** a browser with no session and no sign-in attempt
- **WHEN** it requests `GET /login`
- **THEN** the response is 200 with the sign-in form, the form carries the attempt identifier, and the `idpify_flow` cookie is set

#### Scenario: Form step with a wrong or missing attempt identifier
- **GIVEN** a browser with a sign-in attempt
- **WHEN** it posts valid credentials to `POST /login` with an attempt identifier that differs from the cookie, or with none
- **THEN** the response is 400 with the "sign-in attempt expired" page, the `idpify_flow` cookie is cleared, and no session is created

#### Scenario: Step without any attempt
- **GIVEN** a browser with no `idpify_flow` cookie
- **WHEN** it posts to `/login`, `/login/totp` or `/login/enroll/totp`, or requests `GET /login/mfa` or `GET /login/enroll`
- **THEN** the response is 400 with the "sign-in attempt expired" page and no session is created

#### Scenario: Passkey step without a matching attempt
- **GIVEN** a browser with no sign-in attempt, or a request whose attempt identifier differs from the cookie
- **WHEN** it posts JSON to `/login/passkey/begin`, `/login/passkey/finish`, `/login/enroll/passkey/begin` or `/login/enroll/passkey/finish`
- **THEN** the response is 400 with a JSON body whose `error` says the sign-in expired

#### Scenario: Passkey finish with a body that is not a JSON object
- **WHEN** a browser posts a body that is not a JSON object to `/login/passkey/finish` or `/login/enroll/passkey/finish`
- **THEN** the response is 400 with the JSON error `bad request`

### Requirement: Sign-in steps cannot be skipped
The system MUST refuse the second-factor and enrollment steps for an attempt whose first factor has not succeeded, and MUST NOT create a session until every step the attempt needs has succeeded.

#### Scenario: Second-factor page before the first factor
- **GIVEN** a sign-in attempt with no first factor yet
- **WHEN** the browser requests `GET /login/mfa` or `GET /login/enroll`, or posts a valid TOTP code to `POST /login/totp`
- **THEN** the response is 400 with the "sign-in attempt expired" page and no session is created

#### Scenario: Enrollment step before the first factor
- **GIVEN** a sign-in attempt with no first factor yet
- **WHEN** the browser posts its attempt identifier to `/login/enroll/passkey/begin`
- **THEN** the response is 400 with a JSON error saying the sign-in expired

#### Scenario: No session between the factors
- **GIVEN** a user who must give a second factor
- **WHEN** the password step succeeds
- **THEN** the browser is redirected to the second step and holds no session

### Requirement: Attempt resumes at its next step
The system SHALL send a browser that reopens the sign-in page during an attempt to the step the attempt is waiting for, without asking for the first factor again.

#### Scenario: Sign-in page reopened after the password
- **GIVEN** an attempt whose password step succeeded and which is waiting for a second factor
- **WHEN** the browser requests `GET /login`
- **THEN** the response is a 303 redirect to `/login/mfa`

### Requirement: Return path is a local path
The system SHALL accept a `return` parameter on the sign-in page naming where to go after sign-in. It MUST use the value only when it is a local absolute path: it starts with a single `/` and contains no backslash and no control character (a byte below 0x20, or 0x7f), which browsers drop from URLs. Any other value MUST be replaced by `/account`.

#### Scenario: Safe return path after sign-in
- **GIVEN** a browser that opened `/login?return=/account/totp`
- **WHEN** sign-in completes
- **THEN** the browser is redirected to `/account/totp`

#### Scenario: Unsafe return path is replaced
- **GIVEN** a browser that opened the sign-in page with `return` set to `//evil.test/x`, `https://evil.test/`, `/\evil.test`, `account` or nothing
- **WHEN** sign-in completes
- **THEN** the browser is redirected to `/account`

#### Scenario: Return path with a control character
- **GIVEN** a browser that opened the sign-in page with `return` set to `/` followed by a tab, carriage return or line feed and `/evil.test/x`, or to a path containing a byte 0x7f
- **WHEN** sign-in completes
- **THEN** the browser is redirected to `/account`

#### Scenario: Already signed in
- **GIVEN** a browser with a valid session and no sign-in attempt
- **WHEN** it requests `GET /login?return=<path>`
- **THEN** the response is a 303 redirect to the path if it is a safe local path and to `/account` otherwise, and no sign-in form is shown

### Requirement: Attempt started by an application returns to that request
When an application's authorization request needs the user to sign in, the system SHALL start the attempt on behalf of that request, show the application's name on the sign-in pages, and on completion SHALL return the browser to the stored request rather than to a `return` path.

#### Scenario: OIDC request resumes after sign-in
- **GIVEN** a sign-in attempt started by an OIDC authorization request
- **WHEN** sign-in completes
- **THEN** the browser is redirected to `/authorize/resume` for that request and the application receives its response

#### Scenario: SAML request resumes after sign-in
- **GIVEN** a sign-in attempt started by a SAML AuthnRequest
- **WHEN** sign-in completes
- **THEN** the browser is redirected to `/saml/resume` for that request and the service provider receives its response

### Requirement: Attempt is dropped when its user goes away
The system MUST discard a sign-in attempt whose user no longer exists, and MUST NOT let it reach a session.

#### Scenario: User deleted between the factors
- **GIVEN** an attempt whose first factor succeeded for a user who has since been deleted
- **WHEN** the browser requests `GET /login/mfa` or `GET /login/enroll`, or posts a code to `POST /login/totp`
- **THEN** the response is 400 with the "sign-in attempt expired" page

#### Scenario: Sign-in page restarts after the user is deleted
- **GIVEN** an attempt whose first factor succeeded for a user who has since been deleted
- **WHEN** the browser requests `GET /login`
- **THEN** the attempt is discarded, the browser is redirected to `/login`, and the next page shows a sign-in form for a new attempt

### Requirement: User can cancel a sign-in attempt
The system SHALL discard the attempt when the user cancels with `POST /login/cancel` carrying the attempt's identifier in the `flow` form field. When the attempt was started by an application's request, the system SHALL tell the application that the user cancelled and MUST discard the request so it cannot be resumed. A cancel whose identifier is missing or differs from the `idpify_flow` cookie MUST change nothing, and `GET /login/cancel` MUST NOT cancel anything.

#### Scenario: Cancel a direct sign-in
- **GIVEN** a sign-in attempt that was not started by an application
- **WHEN** the browser posts its attempt identifier to `POST /login/cancel`
- **THEN** the response is a 303 redirect to `/login`, the `idpify_flow` cookie is cleared, and a later post with the old attempt identifier gets 400

#### Scenario: Cancel with nothing to cancel
- **GIVEN** a browser with no sign-in attempt
- **WHEN** it posts to `POST /login/cancel`
- **THEN** the response is a 303 redirect to `/login`

#### Scenario: Cancel an OIDC sign-in
- **GIVEN** an attempt started by an OIDC authorization request with a `state`
- **WHEN** the browser posts its attempt identifier to `POST /login/cancel`
- **THEN** the browser is redirected to the client's redirect URI with `error=access_denied`, the same `state`, the issuer in `iss`, and no `code`

#### Scenario: Cancelled request cannot be resumed
- **GIVEN** an OIDC authorization request whose sign-in was cancelled
- **WHEN** the browser requests `/authorize/resume` for that request
- **THEN** the response is 400 saying the login request expired

#### Scenario: Cancel a SAML sign-in
- **GIVEN** an attempt started by a SAML AuthnRequest
- **WHEN** the browser posts its attempt identifier to `POST /login/cancel`
- **THEN** the service provider receives a SAML Response with top-level status `Responder`, second-level status `AuthnFailed`, and no assertion

#### Scenario: Cancel after the application's request expired
- **GIVEN** an attempt whose application request no longer exists
- **WHEN** the browser posts its attempt identifier to `POST /login/cancel`
- **THEN** the response is a 303 redirect to `/login`

#### Scenario: Cancel without the attempt identifier
- **GIVEN** an attempt started by an OIDC authorization request
- **WHEN** the browser posts to `POST /login/cancel` with no attempt identifier, or with one that differs from the cookie
- **THEN** the response is 400, the `idpify_flow` cookie is kept, the client receives nothing, and the attempt still completes with the user's password

#### Scenario: Cancel by a cross-site link
- **GIVEN** an attempt started by an OIDC authorization request
- **WHEN** the browser requests `GET /login/cancel`
- **THEN** the response is 405, the client receives nothing, and the attempt still completes with the user's password

### Requirement: Attempt expires
The system SHALL keep a sign-in attempt for 15 minutes from its creation and MUST refuse its steps after that. A completed attempt MUST NOT be usable again.

#### Scenario: Step on an expired attempt
- **GIVEN** a sign-in attempt created more than 15 minutes ago
- **WHEN** the browser posts valid credentials with its attempt identifier
- **THEN** the response is 400 with the "sign-in attempt expired" page and no session is created

#### Scenario: Step on a completed attempt
- **GIVEN** an attempt that completed and created a session
- **WHEN** the browser posts the old attempt identifier to `/login/passkey/begin`
- **THEN** the response is 400 with a JSON error saying the sign-in expired

### Requirement: An attempt belongs to one account
Once a factor of an attempt has succeeded for an account, the system MUST refuse any other factor of another account in that attempt, and MUST NOT add that factor's methods to the attempt, also when the two steps run at the same time. The refusal SHALL leave the attempt as it was.

#### Scenario: Password of another account after a passkey
- **GIVEN** `alice` with a passkey and an authenticator app, and an attempt in which her passkey without user verification succeeded, waiting for her second factor
- **WHEN** the browser posts `bob`'s username and password with that attempt's identifier
- **THEN** the response is 401 saying the attempt belongs to another account, no session is created, and the attempt still waits for `alice`'s second factor

#### Scenario: Password and passkey of different accounts at once
- **GIVEN** an attempt with no factor yet
- **WHEN** `alice`'s passkey assertion and `bob`'s password are posted with that attempt's identifier, the password step completing while the passkey step is being verified
- **THEN** the passkey step answers 401 saying the passkey belongs to a different account, and the attempt's methods are `pwd` only

#### Scenario: Same account twice
- **GIVEN** `bob`, with an authenticator app and MFA required, and an attempt in which his password succeeded
- **WHEN** the browser posts `bob`'s password again with that attempt's identifier, then a valid code
- **THEN** both steps succeed and a session for `bob` with `amr` `pwd`, `otp` and `mfa` is created

### Requirement: A step-up attempt ends with its session
An attempt started to add a second factor to an existing session SHALL continue only while that session exists for the same user. Once the session has ended (signed out, revoked by an administrator, or with all of the user's sessions), the system MUST refuse the attempt's second-factor and enrollment steps with the "sign-in attempt expired" page, create no session and store no factor.

#### Scenario: Step-up after the session was revoked
- **GIVEN** `alice`, without a second factor, signed in with her password, and an OIDC request with `acr_values=mfa` that sent her browser to enrollment
- **WHEN** all of `alice`'s sessions are revoked and the browser then posts a valid code for the offered authenticator app secret
- **THEN** the response is 400 with the "sign-in attempt expired" page, no session is created, and `alice` has no authenticator app

#### Scenario: Step-up after signing out
- **GIVEN** `bob`, with an authenticator app, signed in with only his password, and a step-up attempt waiting for his code
- **WHEN** the session is signed out at `/logout` from another browser holding its cookie, and the attempt's browser then posts a valid code with the attempt's identifier
- **THEN** the response is 400 with the "sign-in attempt expired" page and no session is created

#### Scenario: Step-up while the session lives
- **GIVEN** `bob`, with an authenticator app, signed in with only his password, and a step-up attempt waiting for his code
- **WHEN** the browser posts a valid code with the attempt's identifier
- **THEN** the browser continues to the request, and its session has `amr` `pwd`, `otp` and `mfa`

### Requirement: Password is accepted as the first factor
The system SHALL accept a username and password at `POST /login` within a sign-in attempt. When they match an enabled user, the system SHALL record the password method (`pwd`) and the time of authentication on the attempt and redirect the browser to the attempt's next step.

#### Scenario: Correct password with no second factor needed
- **GIVEN** an enabled user with a password and no second factor enrolled, signing in directly
- **WHEN** the browser posts the correct username and password
- **THEN** the response is a 303 redirect to the return path, a session exists whose methods are `pwd`, and the user's last sign-in time is recorded

#### Scenario: Correct password with a second factor needed
- **GIVEN** an enabled user who must give a second factor
- **WHEN** the browser posts the correct username and password
- **THEN** the response is a 303 redirect to the second step and no session exists yet

### Requirement: Usernames match without regard to case
The system SHALL match the submitted username against stored usernames case-insensitively.

#### Scenario: Username in a different case
- **GIVEN** a user stored as `admin`
- **WHEN** the browser signs in as `ADMIN` with the correct password
- **THEN** sign-in succeeds

#### Scenario: Unknown username in any case
- **GIVEN** no user named `ghost` in any case
- **WHEN** the browser signs in as `GHOST`
- **THEN** the response is 401 with "Incorrect username or password."

### Requirement: Failed password sign-in does not reveal account state
The system MUST answer a failed password step with 401 and the same message, "Incorrect username or password.", whether the username is unknown, the password is wrong or empty, or the user has no password. It SHALL redisplay the form with the submitted username and MUST NOT create a session.

#### Scenario: Unknown user
- **WHEN** the browser posts a username that does not exist
- **THEN** the response is 401 with "Incorrect username or password.", the username is kept on the form, and no session is created

#### Scenario: Wrong or empty password
- **GIVEN** an enabled user with a password
- **WHEN** the browser posts that username with a wrong password or an empty one
- **THEN** the response is 401 with "Incorrect username or password." and no session is created

#### Scenario: User without a password
- **GIVEN** a user who has no password set
- **WHEN** the browser posts that username with any password, including an empty one
- **THEN** the response is 401 with "Incorrect username or password." and no session is created

### Requirement: Disabled accounts cannot sign in with a password
The system MUST refuse the password step for a disabled user. It SHALL say "This account is disabled." only when the submitted password is correct, and MUST give the generic message otherwise.

#### Scenario: Disabled user with the correct password
- **GIVEN** a disabled user
- **WHEN** the browser posts that username with the correct password
- **THEN** the response is 401 with "This account is disabled." and no session is created

#### Scenario: Disabled user with a wrong password
- **GIVEN** a disabled user
- **WHEN** the browser posts that username with a wrong password
- **THEN** the response is 401 with "Incorrect username or password." and nothing on the page says the account is disabled

### Requirement: Login hint prefills the username
When an application's request carries a login hint, the system SHALL prefill the username field of the sign-in form with it. The hint MUST NOT sign anyone in.

#### Scenario: OIDC login_hint
- **GIVEN** an OIDC authorization request with `login_hint=alice`
- **WHEN** the sign-in page is shown
- **THEN** the username field contains `alice` and the password is still required

#### Scenario: Hint for an unknown user
- **GIVEN** an OIDC authorization request with a `login_hint` naming no user
- **WHEN** the browser posts that username with any password
- **THEN** the response is 401 with "Incorrect username or password."

### Requirement: One-time code completes the second step
The system SHALL accept a code at `POST /login/totp` for an attempt whose first factor succeeded and whose user has TOTP enabled. Codes follow RFC 6238 with SHA-1, 6 digits and a 30-second period. A code for the current period, the one before or the one after SHALL be accepted. On success the system SHALL record the one-time-code method (`otp`) and move the attempt to its next step.

#### Scenario: Current code after the password
- **GIVEN** an attempt whose password step succeeded for a user with TOTP enabled
- **WHEN** the browser posts the current code
- **THEN** the response is a 303 redirect onward, and the resulting session's methods are `pwd`, `otp`, `mfa`

#### Scenario: Code from the neighbouring period
- **GIVEN** a user with TOTP enabled
- **WHEN** a code for the previous or the next 30-second period is checked
- **THEN** it is accepted

#### Scenario: Code from two periods away
- **GIVEN** a user with TOTP enabled
- **WHEN** a code for a period two or more steps from the current one is checked
- **THEN** it is refused

#### Scenario: Code typed with spaces
- **GIVEN** a user with TOTP enabled
- **WHEN** the current code is submitted with spaces around or inside it
- **THEN** it is accepted

#### Scenario: Published test vectors
- **WHEN** codes are computed for the RFC 6238 Appendix B times with the SHA-1 secret
- **THEN** they equal the codes published in the RFC, truncated to 6 digits

### Requirement: Invalid codes are refused
The system MUST answer an invalid code with 401, redisplay the second-step page with a message that the code is not valid, keep the attempt usable, and MUST NOT create a session.

#### Scenario: Wrong, short, long or non-numeric code
- **GIVEN** an attempt waiting for a one-time code
- **WHEN** the browser posts an empty code, a 5-digit code, a 7-digit code, letters, or a wrong 6-digit code
- **THEN** the response is 401 with a "not valid" message and no session is created

#### Scenario: Correct code after wrong ones
- **GIVEN** an attempt on which wrong codes were refused
- **WHEN** the browser posts the current code on the same attempt
- **THEN** the step succeeds

### Requirement: A code can be used once
The system MUST refuse a code for a time period at or before the last period the user successfully used, in any sign-in attempt.

#### Scenario: Code replayed in a new attempt
- **GIVEN** a user who just signed in with a code
- **WHEN** a second attempt for the same user posts the same code
- **THEN** the response is 401 and no session is created

#### Scenario: Earlier period after a later one
- **GIVEN** a user whose last used period is the current one
- **WHEN** the still-valid code for the previous period is checked
- **THEN** it is refused

### Requirement: The one-time code step needs TOTP on the account
The system MUST refuse `POST /login/totp` when the attempt's user does not have TOTP enabled.

#### Scenario: User without TOTP
- **GIVEN** an attempt whose password step succeeded for a user without TOTP
- **WHEN** the browser posts any code to `POST /login/totp`
- **THEN** the response is 400 with the "sign-in attempt expired" page and no session is created

### Requirement: Test mode accepts a fixed code
When `test_mode.magic_otp` is configured, the system SHALL accept that value in place of a one-time code for every user, both at the second step and when confirming TOTP enrollment. Using it MUST NOT consume a time period. When it is not configured, no fixed code SHALL be accepted.

#### Scenario: Fixed code at the second step
- **GIVEN** `test_mode.magic_otp` is `424242` and a user with TOTP enabled has passed the password step
- **WHEN** the browser posts `424242`
- **THEN** the step succeeds

#### Scenario: Real code still works afterwards
- **GIVEN** a user who just signed in with the fixed code
- **WHEN** a new attempt for that user posts the real current code
- **THEN** the step succeeds

#### Scenario: Fixed code without test mode
- **GIVEN** `test_mode.magic_otp` is not configured
- **WHEN** the browser posts `424242` and it is not the current code
- **THEN** the response is 401

### Requirement: Test mode can show the current code
When `test_mode.show_totp_codes` is on, the system SHALL show the currently valid code on the second-step page and on the TOTP setup pages. When it is off, the code MUST NOT appear.

#### Scenario: Code shown on the second-step page
- **GIVEN** `test_mode.show_totp_codes` is on and a user with TOTP enabled has passed the password step
- **WHEN** the second-step page is shown
- **THEN** it contains a code that is valid for that user's secret at that moment

#### Scenario: Code shown during setup
- **GIVEN** `test_mode.show_totp_codes` is on
- **WHEN** the enrollment page during sign-in or the TOTP setup page under `/account` is shown
- **THEN** it contains a code that is valid for the secret shown on the same page

#### Scenario: Nothing shown without test mode
- **GIVEN** `test_mode.show_totp_codes` is off
- **WHEN** the second-step page is shown
- **THEN** it contains no code and no test-mode notice

### Requirement: A code counts only when its use is recorded
The system MUST accept a TOTP code as a second factor only when it has recorded that the code's time step was used. When that record cannot be saved, the sign-in MUST NOT proceed, so that a code can never be used twice because storage failed.

#### Scenario: Use recorded (TOTP)
- **GIVEN** a user with an authenticator app and working storage
- **WHEN** they submit a valid code
- **THEN** the sign-in proceeds and the same code is refused afterwards

#### Scenario: Use cannot be recorded (TOTP)
- **GIVEN** a server with on-disk storage whose store file cannot be written
- **WHEN** a user submits a valid code for the second factor
- **THEN** the response is 500, no session is created, and the same code is accepted once the file can be written again

### Requirement: A code is used once also under concurrency
The system MUST accept a code only when recording its time period succeeds and that period is later than the last one recorded for the user at the moment it is recorded. When two attempts submit the same code at the same time, at most one of them SHALL succeed. The test mode's fixed code is not limited by this.

#### Scenario: Same code from two attempts at once
- **GIVEN** `bob` with an authenticator app and two attempts in which his password succeeded
- **WHEN** both attempts post the same current code, the second arriving after the first has checked the code but before it recorded it
- **THEN** exactly one of them is redirected onwards, the other answers 401 saying the code is not valid, and only one session is created

#### Scenario: Fixed test code twice at once
- **GIVEN** test mode with a fixed code and `bob` in two attempts after his password
- **WHEN** both attempts post the fixed code at the same time
- **THEN** both continue

### Requirement: Passkey sign-in is a two-call ceremony with a single-use challenge
The system SHALL issue WebAuthn request options with a fresh challenge at `POST /login/passkey/begin` and verify the assertion at `POST /login/passkey/finish`. A challenge MUST be usable for one finish call only, whether that call succeeds or fails.

#### Scenario: Finish without begin (passkey)
- **GIVEN** a sign-in attempt for which no challenge was issued
- **WHEN** the browser posts an assertion to `/login/passkey/finish`
- **THEN** the response is 400 with a JSON error saying the sign-in expired

#### Scenario: Challenge reused after a refused assertion
- **GIVEN** an attempt whose challenge was consumed by a refused assertion
- **WHEN** the browser posts a valid assertion for that same challenge
- **THEN** the response is 400 with a JSON error saying the sign-in expired

#### Scenario: New challenge after a refusal
- **GIVEN** an attempt on which an assertion was refused
- **WHEN** the browser calls begin again and posts a valid assertion for the new challenge
- **THEN** the step succeeds

### Requirement: Passkey alone signs a user in
The system SHALL let an attempt with no identified user sign in with a passkey. The request options MUST NOT list credentials, so the authenticator chooses the account. On success the system SHALL identify the user from the credential, record the hardware-key method (`hwk`), add `user` when the authenticator verified the user, and answer 200 with JSON naming the next URL in `redirect`.

#### Scenario: Passwordless sign-in with user verification
- **GIVEN** a user with a registered passkey and a fresh sign-in attempt
- **WHEN** the browser completes begin and finish with that passkey and user verification
- **THEN** begin returns options with an empty `allowCredentials`, finish returns 200 with a `redirect`, and the resulting session's methods are `hwk`, `user`, `mfa`

#### Scenario: Passwordless sign-in to an application
- **GIVEN** an OIDC request asking for MFA and a user with a registered passkey
- **WHEN** the user signs in with the passkey alone, with user verification
- **THEN** the application receives an ID token whose `amr` is `hwk`, `user`, `mfa` and no second step is asked

### Requirement: Passkey serves as the second factor
For an attempt whose user is already identified, the system SHALL list that user's passkeys in the request options and accept one of them as the second factor.

#### Scenario: Passkey after the password
- **GIVEN** an attempt whose password step succeeded for a user with one passkey
- **WHEN** the browser calls begin and then finish with that passkey
- **THEN** begin returns `allowCredentials` holding exactly that passkey's identifier, finish returns 200, and the resulting session's methods are `pwd`, `hwk`, `user`, `mfa`

#### Scenario: Another account's passkey
- **GIVEN** an attempt whose password step succeeded for one user
- **WHEN** the browser finishes with a valid passkey that belongs to a different user
- **THEN** the response is 401 with a JSON error saying the passkey belongs to a different account, no session is created, and the attempt can still be completed with the right passkey

### Requirement: Invalid assertions are refused
The system MUST answer 401 with a JSON error and MUST NOT create a session when the credential is unknown, a field cannot be decoded, the user handle names another user, the signature does not verify with the stored public key, or the assertion was made for a different origin or relying party.

#### Scenario: Unknown credential
- **WHEN** the browser finishes with a credential that is not registered
- **THEN** the response is 401 with an error saying the passkey is unknown

#### Scenario: Undecodable fields
- **WHEN** the browser finishes with a credential identifier, client data, authenticator data or signature that is not valid base64url
- **THEN** the response is 401 with an error naming an invalid credential id or a malformed assertion

#### Scenario: User handle of another user
- **GIVEN** a valid assertion from one user's passkey
- **WHEN** its user handle is replaced by another user's identifier, or by an undecodable value
- **THEN** the response is 401 with an error saying the user handle does not match

#### Scenario: Signed by a different key
- **GIVEN** a registered credential identifier
- **WHEN** the assertion for it is signed by a key other than the registered one
- **THEN** the response is 401 and no session is created

#### Scenario: Assertion made for another origin
- **GIVEN** a registered passkey
- **WHEN** it signs an assertion whose client data names an origin that is not configured
- **THEN** the response is 401 and no session is created

#### Scenario: Credential identifier only in the id field
- **GIVEN** a valid assertion that omits `rawId` and carries the identifier in `id`
- **WHEN** the browser finishes with it
- **THEN** the step succeeds

### Requirement: Disabled accounts cannot sign in with a passkey
The system MUST refuse an otherwise valid assertion from a passkey whose user is disabled.

#### Scenario: Passkey of a disabled user
- **GIVEN** a disabled user with a registered passkey
- **WHEN** the browser finishes with a valid assertion from it
- **THEN** the response is 401 with an error saying the account is disabled and no session is created

### Requirement: Passkey use is recorded and counter regression is refused
On a successful assertion the system SHALL store the authenticator's signature counter and the time of use with the passkey. The system MUST refuse an assertion whose counter is not greater than the stored one, unless both are zero.

#### Scenario: Use is recorded
- **GIVEN** a registered passkey
- **WHEN** it is used to sign in
- **THEN** the stored passkey holds the counter from the assertion and a last-used time

#### Scenario: Counter did not increase
- **GIVEN** a passkey whose stored counter is 10
- **WHEN** an assertion with counter 10 or lower is verified
- **THEN** it is refused as a possible cloned authenticator

#### Scenario: Authenticator without a counter
- **GIVEN** a passkey whose stored counter is 0
- **WHEN** an assertion with counter 0 is verified
- **THEN** it is accepted

### Requirement: A passkey sign-in counts only when its use is recorded
The system MUST accept a passkey assertion only when it has saved the passkey's new signature counter. When that cannot be saved, the sign-in MUST be refused, so that the counter check cannot be bypassed because storage failed.

#### Scenario: Use recorded (passkey)
- **GIVEN** a user with a passkey and working storage
- **WHEN** they sign in with it
- **THEN** the sign-in succeeds and the stored signature counter is the one from the assertion

#### Scenario: Use cannot be recorded (passkey)
- **GIVEN** a server with on-disk storage whose store file cannot be written
- **WHEN** a user presents a valid passkey assertion
- **THEN** the sign-in is refused with an error, no session is created, and the stored signature counter is unchanged

### Requirement: A second factor is required by the application, the user or the request
The system SHALL require a second factor when any of these holds: the application's MFA policy is `required`; the user is marked as MFA-required; the request asks for MFA (`acr_values=mfa` in OIDC, a `RequestedAuthnContext` asking for MFA in SAML). When a second factor is required, the attempt MUST NOT complete without one: a user with a factor enrolled is sent to the second step, and a user with none is sent to enrollment.

#### Scenario: Application policy required, factor enrolled
- **GIVEN** an application whose MFA policy is `required` and a user with TOTP enabled
- **WHEN** the password step succeeds
- **THEN** the browser is redirected to `/login/mfa` and the page says the application requires a second step

#### Scenario: Application policy required, nothing enrolled
- **GIVEN** an application whose MFA policy is `required` and a user with no second factor
- **WHEN** the password step succeeds
- **THEN** the browser is redirected to `/login/enroll` and no session exists

#### Scenario: User marked MFA-required
- **GIVEN** a user marked as MFA-required with TOTP enabled, and an application whose policy is `none`
- **WHEN** the password step succeeds
- **THEN** the browser is redirected to `/login/mfa`

#### Scenario: Request asks for MFA
- **GIVEN** an application whose policy is `none`, a user with TOTP enabled, and an OIDC request with `acr_values=mfa`
- **WHEN** the password step succeeds
- **THEN** the browser is redirected to `/login/mfa`

### Requirement: Optional policy asks only users who enrolled a factor
With the `optional` policy and no other requirement, the system SHALL ask for a second factor when the user has one enrolled and SHALL complete the sign-in with one factor when the user has none. `optional` is the policy of applications that set none and of a direct sign-in that no application started.

#### Scenario: Optional policy, factor enrolled
- **GIVEN** an application whose policy is `optional` and a user with TOTP enabled
- **WHEN** the password step succeeds and the user gives a valid code
- **THEN** the second-step page was shown without a "required" notice, and the application's ID token has `acr` `mfa` and `amr` `pwd`, `otp`, `mfa`

#### Scenario: Optional policy, nothing enrolled
- **GIVEN** an application whose policy is `optional` and a user with no second factor
- **WHEN** the password step succeeds
- **THEN** sign-in completes and the application receives its response without a second step

#### Scenario: Direct sign-in
- **GIVEN** a browser signing in at `/login` with no application request
- **WHEN** a user with TOTP enabled passes the password step
- **THEN** the browser is redirected to `/login/mfa`

### Requirement: Policy none skips an enrolled second factor
With the `none` policy, the system SHALL complete the sign-in after the first factor even when the user has a second factor enrolled, unless the user or the request requires MFA.

#### Scenario: Policy none, factor enrolled
- **GIVEN** an application whose policy is `none` and a user with TOTP enabled who is not marked MFA-required
- **WHEN** the password step succeeds
- **THEN** sign-in completes and the application's ID token has `acr` `1fa` and `amr` `pwd`

### Requirement: Only unused factors are offered at the second step
The second-step page SHALL offer the factors the user has and has not already used in this attempt: the one-time code when TOTP is enabled, the passkey when at least one passkey is registered, and the password when the user has one and the attempt's methods do not include `pwd`. A password given there SHALL be checked as on the sign-in page, lockout included; a wrong one SHALL show the second-step page again with an error, keep the attempt and create no session.

#### Scenario: User with TOTP only
- **GIVEN** a user with TOTP enabled and no passkey
- **WHEN** the second-step page is shown
- **THEN** it offers the one-time code and does not offer a passkey

#### Scenario: User with a passkey only
- **GIVEN** a user with a passkey and no TOTP
- **WHEN** the second-step page is shown after the password
- **THEN** it offers the passkey and does not offer the password

#### Scenario: Password after a passkey without user verification
- **GIVEN** `alice`, with a password and one passkey that does not verify the user, and an OIDC request with `acr_values=mfa`
- **WHEN** she signs in with that passkey and then posts her password from the second-step page
- **THEN** the passkey step redirects to `/login/mfa`, which offers the password, and after the password the ID token has `amr` `hwk`, `pwd`, `mfa` and `acr` `mfa`

#### Scenario: Wrong password at the second step
- **GIVEN** `alice` at the second step after a passkey without user verification
- **WHEN** she posts a wrong password
- **THEN** the answer is 401 with the second-step page and an error, the browser holds no session, and the correct password then completes the attempt

### Requirement: Single-factor session is stepped up, not restarted
When a request requires MFA and the browser already holds a session that was established with one factor, the system SHALL ask only for the second factor, or for enrollment when the user has none, and MUST NOT ask for the first factor again. The response to the application SHALL then report MFA.

#### Scenario: Step-up with nothing enrolled
- **GIVEN** a user signed in with a password only, with no second factor enrolled
- **WHEN** an OIDC request with `acr_values=mfa` arrives in that browser
- **THEN** the enrollment page is shown without a password prompt, and after enrollment the ID token has `acr` `mfa`

#### Scenario: Step-up from SAML
- **GIVEN** a user signed in with a password only, with TOTP enabled
- **WHEN** a SAML AuthnRequest asking for the MFA context arrives in that browser
- **THEN** the second-step page is shown without a password prompt, and the assertion reports the MFA context after a valid code

#### Scenario: Session that already has MFA
- **GIVEN** a user signed in with two factors
- **WHEN** a request requiring MFA arrives in that browser
- **THEN** the application receives its response with no further prompt

### Requirement: Methods used are reported as amr and acr
The system SHALL record the methods used in a sign-in as `pwd` (password), `otp` (one-time code), `hwk` (passkey) and `user` (the passkey verified the user). It SHALL add `mfa` when two different ones of `pwd`, `otp` and `hwk` were used, or when `hwk` and `user` are both present. The authentication class SHALL be `mfa` when `mfa` is among the methods and `1fa` otherwise. A sign-in whose methods already include `mfa` MUST NOT be asked for a further factor.

#### Scenario: Password only
- **WHEN** a sign-in completes with a password alone
- **THEN** the methods are `pwd` and the class is `1fa`

#### Scenario: Password and one-time code
- **WHEN** a sign-in completes with a password and a one-time code
- **THEN** the methods are `pwd`, `otp`, `mfa` and the class is `mfa`

#### Scenario: Passkey with user verification alone
- **GIVEN** an OIDC request with `acr_values=mfa`
- **WHEN** a user signs in with a passkey that verified the user
- **THEN** the methods are `hwk`, `user`, `mfa`, the class is `mfa`, and no second step is asked

#### Scenario: Password and passkey
- **WHEN** a sign-in completes with a password and a passkey that verified the user
- **THEN** the methods are `pwd`, `hwk`, `user`, `mfa` and the class is `mfa`

### Requirement: Enrollment is offered when MFA is required and nothing is enrolled
When a sign-in attempt requires a second factor and its user has none, the system SHALL show an enrollment page at `GET /login/enroll` offering a TOTP authenticator and a passkey. The page SHALL show a new TOTP secret as text and as a QR code. The secret MUST stay the same for the rest of the attempt. The system MUST NOT create a session until enrollment succeeds.

#### Scenario: Enrollment page after the password
- **GIVEN** an application whose MFA policy is `required` and a user with no second factor
- **WHEN** the password step succeeds and the browser follows the redirect
- **THEN** the response is 200 with the "Set up two-step verification" page showing a TOTP secret, and the browser holds no session

#### Scenario: Reloading keeps the secret
- **GIVEN** an attempt showing the enrollment page
- **WHEN** the browser requests `GET /login/enroll` again
- **THEN** the page shows the same secret

#### Scenario: Enrollment page before the first factor
- **GIVEN** a sign-in attempt with no first factor yet
- **WHEN** the browser requests `GET /login/enroll`
- **THEN** the response is 400 with the "sign-in attempt expired" page

### Requirement: TOTP is enrolled by confirming a code
The system SHALL enable TOTP for the user when a valid code for the secret shown is posted to `POST /login/enroll/totp`, store that secret, mark the code's time period as used, record the one-time-code method on the attempt and continue the sign-in. An invalid code MUST leave the user's account unchanged.

#### Scenario: Valid confirmation code
- **GIVEN** an attempt showing the enrollment page with a secret
- **WHEN** the browser posts the current code for that secret
- **THEN** the user has TOTP enabled with that secret, the sign-in continues, and the application's ID token has `amr` `pwd`, `otp`, `mfa`

#### Scenario: Wrong confirmation code
- **GIVEN** an attempt showing the enrollment page with a secret
- **WHEN** the browser posts a wrong code
- **THEN** the response is 401 with a "not valid" message, the page shows the same secret, and the user does not have TOTP enabled

#### Scenario: Confirmation before the page was shown
- **GIVEN** an attempt that was redirected to enrollment but for which no secret has been shown
- **WHEN** the browser posts a code to `POST /login/enroll/totp`
- **THEN** the response is 400 with the "sign-in attempt expired" page and the user does not have TOTP enabled

#### Scenario: Confirmation code cannot be replayed at the next sign-in
- **GIVEN** a user who just enrolled TOTP with a code
- **WHEN** a new attempt for that user posts the same code at the second step
- **THEN** the response is 401

### Requirement: A passkey is enrolled by a registration ceremony
The system SHALL issue WebAuthn creation options with a fresh challenge at `POST /login/enroll/passkey/begin`, and SHALL store the passkey when a valid registration is posted to `POST /login/enroll/passkey/finish`. It SHALL then record `hwk` on the attempt, and `user` when the authenticator verified the user, and answer 200 with JSON naming the next URL in `redirect`.

#### Scenario: Passkey enrolled with user verification
- **GIVEN** an attempt showing the enrollment page
- **WHEN** the browser completes begin and finish with a new authenticator that verifies the user
- **THEN** the user has one stored passkey marked as user-verified, TOTP stays disabled, and the application's ID token has `amr` `pwd`, `hwk`, `user`, `mfa` and `acr` `mfa`

#### Scenario: Creation options name the relying party and the user
- **GIVEN** an attempt showing the enrollment page for user `alice`
- **WHEN** the browser posts its attempt identifier to `/login/enroll/passkey/begin`
- **THEN** the response is 200 with options whose relying-party ID is the configured one and whose user name is `alice`

#### Scenario: Registration without a name
- **WHEN** a registration is finished without a `name`
- **THEN** the stored passkey's name starts with "Passkey " followed by the current date

### Requirement: Invalid passkey registrations are refused
The system MUST answer 400 with a JSON error and store nothing when no challenge was issued, the challenge was already used, the registration cannot be decoded, the registration was made for a different origin, or the credential is already registered to any account.

#### Scenario: Finish without begin (enrollment)
- **GIVEN** an enrollment attempt for which no challenge was issued
- **WHEN** the browser posts a registration to `/login/enroll/passkey/finish`
- **THEN** the response is 400 with a JSON error saying the sign-in expired

#### Scenario: Malformed registration
- **WHEN** the browser finishes with client data or an attestation object that is not valid base64url
- **THEN** the response is 400 with the error `malformed registration response`

#### Scenario: Challenge reused after a refusal
- **GIVEN** an attempt whose challenge was consumed by a refused registration
- **WHEN** the browser posts a valid registration for that same challenge
- **THEN** the response is 400 with a JSON error saying the sign-in expired

#### Scenario: Registration made for another origin
- **WHEN** the browser finishes with a registration whose client data names an origin that is not configured
- **THEN** the response is 400, the user has no passkey, and the browser holds no session

#### Scenario: Credential already registered to another account
- **GIVEN** an authenticator credential registered to one user
- **WHEN** a different user finishes enrollment with the same credential
- **THEN** the response is 400 with an error saying the passkey is already registered, and nothing is stored for the second user

### Requirement: The enrolled factor is used at the next sign-in
A factor enrolled during sign-in SHALL be asked for at the user's next sign-in that needs a second factor, in place of enrollment.

#### Scenario: Passkey enrolled during sign-in is offered next time
- **GIVEN** a user who enrolled a passkey during a required-MFA sign-in
- **WHEN** the user next passes the password step for the same application
- **THEN** the second-step page offers the passkey, and using it completes the sign-in with `amr` `pwd`, `hwk`, `user`, `mfa`

### Requirement: Enrollment only when it is the sign-in's next step
The enrollment page and every enrollment endpoint MUST act only for a sign-in attempt that needs a second factor and whose user has none left to use in it. For any other attempt they MUST store nothing: the page and the TOTP confirmation SHALL redirect to `/login/mfa` when the user has a factor to use there, else show the expired page, and the passkey endpoints SHALL answer 403 with a JSON error and `redirect` `/login/mfa`.

#### Scenario: User with an authenticator app enrols a passkey
- **GIVEN** `bob`, who has an authenticator app, after the password step of a sign-in
- **WHEN** the browser posts to `/login/enroll/passkey/begin` and `/login/enroll/passkey/finish` with a new authenticator
- **THEN** both answer 403 with `redirect` `/login/mfa`, `bob` has no passkey, and the browser holds no session

#### Scenario: Passkey-only user enrols an authenticator app
- **GIVEN** `alice`, who has only a passkey, after the password step of a sign-in that requires a second factor
- **WHEN** the browser requests `GET /login/enroll` and posts a code to `/login/enroll/totp`
- **THEN** both answer 303 to `/login/mfa`, no TOTP secret is shown, `alice` does not have TOTP enabled, and the browser holds no session

#### Scenario: No second factor needed
- **GIVEN** a user with no second factor who signed in with the password through an app whose MFA policy is `optional`
- **WHEN** the browser posts its attempt to `/login/enroll/totp` and `/login/enroll/passkey/begin`
- **THEN** they answer 400 with the "sign-in attempt expired" page and a JSON error, and the user has no TOTP and no passkey

#### Scenario: Forced enrollment still works
- **GIVEN** an application whose MFA policy is `required` and a user with no second factor
- **WHEN** the password step succeeds and the browser confirms a valid code at `/login/enroll/totp`
- **THEN** the user has TOTP enabled and the sign-in completes with `amr` `pwd`, `otp`, `mfa`

### Requirement: Accounts lock after too many wrong passwords
When the configuration has `lockout`, the system SHALL count wrong passwords for an existing user with a password at the sign-in page, the test-mode password grant and the Firebase Identity Toolkit's password sign-in. After `attempts` wrong passwords in a row the account MUST be locked for `duration`: every password attempt for it is refused, the correct password included, and refused attempts are not counted. Without `lockout` no account is ever locked.

#### Scenario: Account locked after too many wrong passwords
- **GIVEN** `lockout` with `attempts` 3 and `duration` "1m"
- **WHEN** the browser posts a user's username with a wrong password three times and then with the correct password
- **THEN** the first three answers are 401 with "Incorrect username or password.", and the fourth is 401 with "This account is locked after too many failed sign-ins. Try again in 60 seconds." and no session is created

#### Scenario: Lockout off by default
- **GIVEN** no `lockout` in the configuration
- **WHEN** the browser posts a wrong password twenty times and then the correct password
- **THEN** the last sign-in succeeds

#### Scenario: Unknown usernames are not counted
- **GIVEN** `lockout` with `attempts` 2
- **WHEN** the browser posts a username that does not exist three times
- **THEN** every answer is 401 with "Incorrect username or password."

### Requirement: A lockout ends and success resets the count
A locked account SHALL accept a password again once `duration` has passed; the first wrong password after that MUST lock it again. A successful password sign-in SHALL set the count to zero.

#### Scenario: Lockout ends and a wrong password locks again
- **GIVEN** an account locked with `duration` "1m"
- **WHEN** a minute passes, a wrong password is posted, and then the correct one
- **THEN** the wrong password is answered "Incorrect username or password." and the correct one is refused as locked

#### Scenario: Success resets the count
- **GIVEN** `lockout` with `attempts` 3
- **WHEN** two wrong passwords, the correct password, then two more wrong passwords and the correct password are posted
- **THEN** both correct passwords sign the user in

### Requirement: Locked accounts are refused at the password grant and the toolkit
The test-mode password grant SHALL count and refuse like the sign-in page, answering a locked account with 400 `invalid_grant`; the Firebase Identity Toolkit's password sign-in SHALL answer it with 400 `TOO_MANY_ATTEMPTS_TRY_LATER` in Google's error shape.

#### Scenario: Password grant counts and refuses
- **GIVEN** `lockout` with `attempts` 2 and the password grant enabled
- **WHEN** a client requests tokens with a wrong password twice and then with the correct one
- **THEN** the first two answers are 400 `invalid_grant` "incorrect username or password" and the third is 400 `invalid_grant` with a description saying the account is locked, and no tokens are issued

#### Scenario: Firebase toolkit counts and refuses
- **GIVEN** the Firebase profile with the toolkit and `lockout` with `attempts` 2
- **WHEN** `signInWithPassword` is called with a wrong password twice and then with the correct one
- **THEN** the third answer is 400 with the message "TOO_MANY_ATTEMPTS_TRY_LATER : We have blocked all requests from this device due to unusual activity. Try again later." and no tokens

### Requirement: Locked accounts can be unlocked
An administrator SHALL see a locked account's lock on its user page and be able to unlock it with a CSRF-protected form; the test API SHALL offer `POST /test/users/{username}/unlock` (204, 404 for an unknown user). Unlocking, `/test/reset` and a restart set the count to zero.

#### Scenario: Admin unlocks an account
- **GIVEN** a locked account
- **WHEN** an administrator opens its user page and posts Unlock with the CSRF token
- **THEN** the page showed "Locked until", the answer redirects back to the user page, and the correct password signs the user in

#### Scenario: Unlock without CSRF token
- **GIVEN** a locked account
- **WHEN** an administrator posts Unlock without the CSRF token
- **THEN** the answer is 403 and the account stays locked

#### Scenario: Test API unlocks
- **GIVEN** a locked account and the test API
- **WHEN** `POST /test/users/{username}/unlock` is called with the key
- **THEN** the answer is 204 and the correct password signs the user in

#### Scenario: Unlock of an unknown user
- **WHEN** `POST /test/users/nosuch/unlock` is called with the key
- **THEN** the answer is 404

#### Scenario: Reset unlocks
- **GIVEN** a locked account
- **WHEN** `/test/reset` is called
- **THEN** the correct password signs the user in

### Requirement: Lockout settings are checked
The system MUST refuse at start a `lockout` with `attempts` outside 1 to 100, a `duration` outside 1s to 24h or missing, or an unknown member, naming the problem.

#### Scenario: Lockout from the configuration file
- **GIVEN** `"lockout": {"attempts": 5, "duration": "15m"}`
- **WHEN** the configuration is loaded
- **THEN** it loads with 5 attempts and 15 minutes

#### Scenario: Invalid lockout settings
- **WHEN** the configuration has `lockout` with `attempts` 0, or `duration` "500ms", or `duration` missing, or an unknown member
- **THEN** loading fails with an error that starts with "lockout:" and names the problem

### Requirement: Repeated lockouts grow longer
When `lockout` has `max_duration`, each lockout of an account after its first, until a successful sign-in, SHALL last twice as long as the one before, but never longer than `max_duration`. A successful sign-in MUST make the next lockout last `duration` again. Without `max_duration` every lockout lasts `duration`.

#### Scenario: Repeated lockouts grow
- **GIVEN** `lockout` with `attempts` 2, `duration` "1m" and `max_duration` "10m"
- **WHEN** alice is locked, the minute passes, a wrong password locks her again, and the correct password is posted
- **THEN** the correct password is refused with "Try again in 120 seconds."

#### Scenario: Growth is capped
- **GIVEN** `lockout` with `attempts` 1, `duration` "1m" and `max_duration` "3m"
- **WHEN** alice is locked three times, each time after the lockout before has passed
- **THEN** the third lockout lasts 180 seconds

#### Scenario: Success resets the growth
- **GIVEN** `lockout` with `attempts` 1, `duration` "1m" and `max_duration` "10m", and alice locked twice
- **WHEN** her lockout passes, she signs in with the correct password, and then posts a wrong password
- **THEN** the new lockout lasts 60 seconds

### Requirement: Growing lockout settings are checked
The system MUST refuse at start a `lockout.max_duration` shorter than `duration` or longer than 24h, naming the problem.

#### Scenario: Invalid max_duration
- **WHEN** the configuration has `lockout` with `duration` "5m" and `max_duration` "1m", or `max_duration` "48h"
- **THEN** loading fails with an error that starts with "lockout:" and names `max_duration`

### Requirement: Lockout settings through the test API
With the key, `GET /test/lockout` SHALL answer the lockout settings in force (or `null`) and the locked accounts with when each lock ends; `PUT /test/lockout` SHALL set the settings, checked as the configuration's `lockout` block, keeping counts and locks; `DELETE /test/lockout` SHALL turn lockout off and clear every count and lock. `/test/reset` and a restart SHALL restore the configured settings.

#### Scenario: Lockout switched on at runtime
- **GIVEN** a server without lockout
- **WHEN** a test sends `{"attempts": 2, "duration": "1m"}` to `PUT /test/lockout` and then signs in twice with a wrong password
- **THEN** the answer is 204, the correct password is refused as locked, and `GET /test/lockout` lists the account

#### Scenario: Lockout switched off at runtime
- **GIVEN** a configured lockout and a locked account
- **WHEN** a test calls `DELETE /test/lockout`
- **THEN** the correct password signs the user in, wrong passwords no longer lock, and `GET /test/lockout` answers `null` settings

#### Scenario: Refused lockout settings
- **WHEN** a test sends `{"attempts": 0, "duration": "1m"}`, a member that is not a setting, or a body that is not JSON to `PUT /test/lockout`
- **THEN** the answers are 400 with the configuration check's message, and the settings are unchanged

#### Scenario: Reset restores the configured lockout
- **GIVEN** a configured lockout that a test turned off
- **WHEN** `/test/reset` is called
- **THEN** wrong passwords lock the account again after the configured number

### Requirement: Locking an account through the test API
With the key and lockout on, `POST /test/users/{username}/lock` SHALL lock the account as the threshold's wrong passwords would (the same length, growing as repeated lockouts do) and answer 200 with when the lock ends; on a locked account it SHALL change nothing. With lockout off it SHALL answer 409, and 404 for an unknown user.

#### Scenario: Test API locks an account
- **GIVEN** a lockout of 1 minute
- **WHEN** a test calls `POST /test/users/alice/lock`
- **THEN** the answer is 200 with `seconds` 60, and the correct password is refused as locked

#### Scenario: Repeated locks grow
- **GIVEN** a lockout of 1 minute with `max_duration` 10 minutes
- **WHEN** a test locks `alice`, lets the lock end, and locks her again
- **THEN** the second answer's `seconds` is 120

#### Scenario: Lock of a locked account
- **GIVEN** a locked account
- **WHEN** a test calls `POST /test/users/alice/lock` again
- **THEN** the lock's end is unchanged

#### Scenario: Lock refused
- **WHEN** a test locks an account on a server without lockout, or locks user `nosuch`
- **THEN** the answers are 409 and 404

### Requirement: Enrollment is not offered while the password can be used
A sign-in attempt that needs a second factor MUST NOT go to enrollment while its user has a password the attempt has not used: the attempt SHALL go to the second step, and the enrollment page and endpoints SHALL refuse it as for a user with a factor left to use. This SHALL hold for sign-in and for the account page's step-up.

#### Scenario: Passkey without user verification does not lead to enrollment
- **GIVEN** `alice`, with a password and one passkey that does not verify the user, no TOTP, and an OIDC request with `acr_values=mfa`
- **WHEN** she signs in with that passkey and the browser then requests `GET /login/enroll` and posts a code to `/login/enroll/totp` with a secret of its own
- **THEN** the passkey step redirects to `/login/mfa`, both enrollment requests answer 303 to `/login/mfa`, `alice` does not have TOTP enabled, and the browser holds no session

#### Scenario: Account step-up after a passkey without user verification
- **GIVEN** `alice`, with a password and one passkey that does not verify the user, signed in with that passkey only
- **WHEN** she starts the step-up for adding an authenticator app on the account page
- **THEN** it leads to `/login/mfa` offering the password, not to enrollment

#### Scenario: Passkey sign-in with no second factor needed
- **GIVEN** `alice`, with a password and one passkey that does not verify the user, and an application whose MFA policy is `optional`
- **WHEN** she signs in with that passkey
- **THEN** the sign-in completes with `amr` `hwk` and no second step is asked

### Requirement: The account page's current password is checked under the lockout
When the configuration has `lockout`, the current password a user gives to change their password on the account page SHALL be counted like a password at the sign-in page: a wrong one counts toward the lockout, and while the account is locked the change MUST be refused, the correct current password included, and the password MUST stay as it was.

#### Scenario: Account-page password change counts toward the lockout
- **GIVEN** `lockout` with `attempts` 3 and `duration` "1m", and alice signed in
- **WHEN** she submits the password change form with a wrong current password three times
- **THEN** each answer is 400 with "Current password is incorrect.", and the sign-in page then refuses her correct password with the lockout text

#### Scenario: Account-page password change refused while locked
- **GIVEN** alice's account locked after three wrong current passwords on the account page
- **WHEN** she submits the form with her correct current password and a new password
- **THEN** the answer is 400 with "This account is locked after too many failed sign-ins. Try again in 60 seconds.", and her password is unchanged

### Requirement: Every refused password costs one hash
Every password check, and every CIBA user code check, MUST cost one hash at the configured cost whatever the answer: for an unknown user, a user without a password (or user code), a wrong password, and a locked account alike, so the time does not tell which usernames exist or which accounts are locked.

#### Scenario: Every refused password costs one hash
- **GIVEN** lockout after one wrong password, and `bob` without a password
- **WHEN** the sign-in page gets an unknown username, `bob`, a wrong password for `alice`, and then `alice`'s right password while her account is locked
- **THEN** each of the four checks costs one hash

### Requirement: A waiting request follows the current MFA policy
When a stored OIDC, SAML or device request is resumed after sign-in, the system MUST apply the MFA policy its client or service provider has at that time. A policy set to `required` while the request waited SHALL make the request ask for a second factor (or its enrollment) before it is answered; a requirement the request already had stays.

#### Scenario: Policy raised while the request waits
- **GIVEN** an OIDC request of `web`, a SAML request of `http://sp.test/metadata` and a device sign-in of `cli`, each waiting at the sign-in page, and `alice` without a second factor
- **WHEN** the application's MFA policy is set to `required` and `alice` then signs in with her password
- **THEN** each gets the enrollment page of a second factor, not an answer to the application

### Requirement: Unfinished sign-ins end with the user's credentials
When a user's password is changed (account page, admin form, test API), all of their sessions are revoked, their second factors are reset, or they are disabled or deleted, the system MUST end that user's unfinished sign-ins: browser attempts that have proved a factor and Identity Toolkit sign-ins waiting for a second factor. Other users' sign-ins SHALL be kept.

#### Scenario: Unfinished sign-ins end with the user's credentials
- **GIVEN** a browser in which `bob` has proved his password and waits at the second-factor page
- **WHEN** his password is changed on the account page or by the test API, his sessions are revoked, his second factors are reset, or he is disabled and enabled again
- **THEN** that sign-in attempt is gone, while revoking `alice`'s sessions keeps it
