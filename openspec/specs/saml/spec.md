# saml Specification

## Purpose
The SAML 2.0 identity provider: single sign-on and the assertion, signed requests, encryption of assertions, NameIDs and attributes, metadata, and Single Logout over the front channel and SOAP.

## Requirements

### Requirement: AuthnRequests arrive by Redirect or POST
The system SHALL accept an AuthnRequest at `/saml/sso` with the HTTP-Redirect binding (GET, deflated and base64-encoded) and the HTTP-POST binding (POST, base64-encoded), together with an optional `RelayState`. Other methods MUST get 405. A valid request SHALL be stored and the browser redirected to `/saml/resume`, so that the session cookie is present on a same-site request.

#### Scenario: Redirect binding
- **GIVEN** a registered service provider
- **WHEN** the browser requests `GET /saml/sso` with a valid deflated AuthnRequest and `RelayState=rs-1`, and the user signs in
- **THEN** the browser receives a page that posts a `SAMLResponse` and `RelayState=rs-1` to the service provider's ACS URL

#### Scenario: POST binding
- **WHEN** the browser posts a valid base64 AuthnRequest to `/saml/sso`
- **THEN** the response is a 303 redirect to `/saml/resume` for the stored request

#### Scenario: Other method (SSO)
- **WHEN** a client sends `PUT /saml/sso`
- **THEN** the response is 405

### Requirement: Malformed requests are refused
The system MUST answer 400 "Invalid SAML request" when the request is missing, is not valid base64, is not deflated on the Redirect binding, is not well-formed XML, contains a DTD, or its root element is not an AuthnRequest.

#### Scenario: Missing or undecodable request
- **WHEN** the browser requests `/saml/sso` with no `SAMLRequest`, with invalid base64, or on the Redirect binding with data that is not deflated
- **THEN** the response is 400 "Invalid SAML request"

#### Scenario: Not XML or wrong root
- **WHEN** the decoded request is not XML, or its root is another element such as a LogoutRequest
- **THEN** the response is 400 "Invalid SAML request"

#### Scenario: Document type declaration
- **WHEN** the decoded request contains a `<!DOCTYPE` declaration
- **THEN** the response is 400 "Invalid SAML request"

### Requirement: Only registered service providers and endpoints are served
The system MUST refuse a request whose issuer is not a registered service provider, whose `AssertionConsumerServiceURL` is not one of that provider's registered ACS URLs, or whose `ProtocolBinding` is not HTTP-POST. The response SHALL go to the requested ACS URL when one is given and to the first registered one otherwise.

#### Scenario: Unknown service provider (SSO)
- **WHEN** an AuthnRequest names an issuer that is not registered
- **THEN** the response is 400 "Unknown service provider"

#### Scenario: Unregistered ACS URL
- **WHEN** an AuthnRequest carries an `AssertionConsumerServiceURL` that is not registered for its issuer
- **THEN** the response is 400 "Invalid AssertionConsumerServiceURL" and nothing is posted to that URL

#### Scenario: Unsupported response binding
- **WHEN** an AuthnRequest asks for the HTTP-Artifact `ProtocolBinding`
- **THEN** the response is 400 "Unsupported binding"

#### Scenario: Registered ACS URL and POST binding named explicitly
- **WHEN** an AuthnRequest names a registered ACS URL and the HTTP-POST `ProtocolBinding`
- **THEN** the request is accepted

### Requirement: An existing session gives single sign-on
The system SHALL answer an AuthnRequest from a browser that holds a session without showing a sign-in page, unless the request or the MFA policy demands more.

#### Scenario: Signed-in user
- **GIVEN** a browser with a session
- **WHEN** it sends a valid AuthnRequest
- **THEN** the service provider receives a successful Response without a sign-in page

### Requirement: IsPassive never shows a page
For an AuthnRequest with `IsPassive="true"` the system MUST NOT show a sign-in page. It SHALL answer with an assertion when the session satisfies the request, and otherwise with a Response whose status is `Responder` / `NoPassive`, addressed to the request and carrying its RelayState.

#### Scenario: Passive without a session
- **GIVEN** a browser with no session
- **WHEN** it sends an AuthnRequest with `IsPassive="true"` and a RelayState
- **THEN** the service provider receives a Response with `InResponseTo` the request, status `Responder` and `NoPassive`, the RelayState, and no assertion

#### Scenario: Passive with a session
- **GIVEN** a browser with a session
- **WHEN** it sends an AuthnRequest with `IsPassive="true"`
- **THEN** the service provider receives a successful Response with an assertion

#### Scenario: Passive when a second factor would be needed
- **GIVEN** a browser with a single-factor session
- **WHEN** it sends a passive AuthnRequest asking for the MFA authentication context
- **THEN** the service provider receives a `NoPassive` Response

### Requirement: ForceAuthn demands a fresh sign-in
For an AuthnRequest with `ForceAuthn="true"` the system SHALL make the user sign in again even though a session exists. One fresh sign-in MUST satisfy the request.

#### Scenario: ForceAuthn with a session
- **GIVEN** a browser with a session
- **WHEN** it sends an AuthnRequest with `ForceAuthn="true"`
- **THEN** the sign-in page is shown, and after one sign-in the service provider receives a Response for that request

### Requirement: Requested authentication context can demand MFA
The system SHALL treat an AuthnRequest whose `RequestedAuthnContext` names an MFA class as requiring a second factor, in addition to the service provider's MFA policy.

#### Scenario: MFA context requested
- **GIVEN** a browser with a single-factor session and a user with TOTP enabled
- **WHEN** it sends an AuthnRequest whose `RequestedAuthnContext` is the REFEDS MFA profile
- **THEN** the second-step page is shown, and after a valid code the assertion reports the MFA context

#### Scenario: Recognised and unrecognised classes
- **WHEN** a `RequestedAuthnContext` is examined
- **THEN** classes that denote multi-factor authentication count as asking for MFA, and password-only classes or no context do not

### Requirement: Sign-in can start at the identity provider
The system SHALL start an unsolicited sign-in at `GET /saml/idp-init?sp=<entity ID>`, with an optional `RelayState`. The Response SHALL go to the service provider's first ACS URL and MUST NOT carry `InResponseTo`.

#### Scenario: IdP-initiated sign-in
- **GIVEN** a signed-in browser and a registered service provider
- **WHEN** it requests `/saml/idp-init` with that provider's entity ID
- **THEN** the service provider receives a Response with `Destination` its ACS URL and no `InResponseTo`

#### Scenario: Unknown service provider (SSO)
- **WHEN** a browser requests `/saml/idp-init` with an entity ID that is not registered
- **THEN** the response is 404 "Unknown service provider"

### Requirement: A stored request can be resumed only while it exists
The system MUST refuse `/saml/resume` for a request that is unknown, expired or not a SAML request, and MUST NOT send a Response when the service provider was removed while the user signed in.

#### Scenario: Unknown request
- **WHEN** a browser requests `/saml/resume` with an unknown request identifier
- **THEN** the response is 400 saying the login request expired

#### Scenario: OIDC request at the SAML resume endpoint
- **GIVEN** a stored OIDC request
- **WHEN** a browser requests `/saml/resume` with its identifier
- **THEN** the response is 400 saying the login request expired

#### Scenario: Service provider removed during sign-in
- **GIVEN** an AuthnRequest waiting for sign-in
- **WHEN** its service provider is deleted and the user then signs in
- **THEN** the response is 400 saying the service provider was removed, and no Response is posted

### Requirement: Request IDs and RelayState are bounded
The system MUST refuse with 400 "Invalid SAML request", before storing anything, an AuthnRequest whose ID is longer than 256 bytes, and a RelayState longer than 8192 bytes at `/saml/sso` on both bindings and at IdP-initiated sign-in. A RelayState longer than the 80 bytes the SAML bindings specification names SHALL still be accepted and returned unchanged, as other identity providers do.

#### Scenario: ID at the limit
- **GIVEN** a registered service provider
- **WHEN** the browser sends an AuthnRequest whose ID is 256 bytes long
- **THEN** the response is a 303 redirect to `/saml/resume`

#### Scenario: ID too long
- **WHEN** the browser sends an AuthnRequest whose ID is 257 bytes long, on either binding
- **THEN** the response is 400 "Invalid SAML request" and no request is stored

#### Scenario: RelayState over 80 bytes
- **GIVEN** a registered service provider
- **WHEN** the browser sends a valid AuthnRequest with a 200-byte RelayState and the user signs in
- **THEN** the page posts the same 200-byte RelayState to the service provider's ACS URL

#### Scenario: RelayState too long
- **WHEN** the browser sends a valid AuthnRequest with a RelayState of 8193 bytes, on either binding, or starts IdP-initiated sign-in with one
- **THEN** the response is 400 and no request is stored

### Requirement: Responses are delivered by HTTP-POST
The system SHALL deliver a Response as a page that posts `SAMLResponse` (base64) and the request's `RelayState`, when there was one, to the ACS URL. The Response SHALL carry the issuer, the ACS URL as `Destination`, and `InResponseTo` the AuthnRequest.

#### Scenario: Response envelope
- **GIVEN** an AuthnRequest with ID `_req123` and RelayState `rs-1`
- **WHEN** the user signs in
- **THEN** the browser receives a form whose action is the ACS URL, with `RelayState` `rs-1` and a `SAMLResponse` whose `InResponseTo` is `_req123`

### Requirement: The assertion is always signed and the Response optionally
The system SHALL sign the assertion with RSA-SHA256 using the key published in the metadata, with an enveloped signature placed directly after the assertion's Issuer. When the service provider's "sign response" setting is on, the Response SHALL be signed as well; when it is off, the Response MUST NOT carry its own signature.

#### Scenario: Assertion signature
- **WHEN** a service provider receives a Response
- **THEN** the assertion's signature verifies with the certificate from the metadata

#### Scenario: Sign response on
- **GIVEN** a service provider with "sign response" on
- **WHEN** it receives a Response
- **THEN** both the Response's and the assertion's signatures verify

#### Scenario: Sign response off
- **GIVEN** a service provider with "sign response" off
- **WHEN** it receives a Response
- **THEN** the Response has no signature of its own and the assertion's signature verifies

#### Scenario: Verified by an independent implementation
- **WHEN** Responses produced by the system are checked with an independent XML signature implementation
- **THEN** the signatures verify

### Requirement: The subject is named in the format the service provider expects
The NameID SHALL follow the service provider's configured format, or the format in the request's `NameIDPolicy` when that is email, persistent or transient. Email format SHALL carry the user's email address, falling back to the username when there is none; persistent the user's stable identifier; transient a fresh random value per Response; unspecified the username. An unsupported requested format MUST be ignored in favour of the configured one.

#### Scenario: Email by default
- **GIVEN** a service provider configured for the email format and a user with an email address
- **WHEN** a Response is issued
- **THEN** the NameID has the email format and the user's email address

#### Scenario: Persistent requested
- **WHEN** an AuthnRequest's `NameIDPolicy` asks for the persistent format
- **THEN** the NameID has the persistent format and the user's stable identifier

#### Scenario: Transient requested
- **WHEN** two AuthnRequests ask for the transient format for the same user
- **THEN** the two NameIDs differ and neither reveals the username or the user's identifier

#### Scenario: Unsupported format requested
- **WHEN** an AuthnRequest's `NameIDPolicy` asks for a format the system does not support
- **THEN** the NameID follows the service provider's configured format

#### Scenario: Unspecified configured
- **GIVEN** a service provider configured for the unspecified format
- **WHEN** a Response is issued
- **THEN** the NameID is the username

#### Scenario: Email format without an email address
- **GIVEN** a user with no email address and a service provider configured for the email format
- **WHEN** a Response is issued
- **THEN** the NameID is the username

### Requirement: The assertion carries the user's attributes
The assertion SHALL carry the attributes `username` and `uid` always; `email`, `name` and `groups` when the user has them; one attribute per custom claim, multi-valued for list claims; and `amr` with the methods used to sign in. Empty profile fields MUST NOT produce attributes. Values MUST be XML-escaped.

#### Scenario: Full profile
- **GIVEN** a user with a name, an email address, a group, a text claim containing `&`, a list claim and a numeric claim
- **WHEN** a Response is issued after a password sign-in
- **THEN** the assertion has `username`, `uid`, `email`, `name`, `groups`, the three claims with the list as separate values and the `&` escaped, and `amr` `pwd`

#### Scenario: Empty profile
- **GIVEN** a user with no email address, name, groups or claims
- **WHEN** a Response is issued
- **THEN** the assertion has `username` and `amr` and no `email`, `name` or `groups` attribute

### Requirement: The authentication context reports whether MFA was used
The assertion's authentication context class SHALL be `https://refeds.org/profile/mfa` when the session was established with MFA and `urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport` otherwise.

#### Scenario: Single factor
- **WHEN** a Response is issued for a session with one factor
- **THEN** the authentication context is PasswordProtectedTransport and not the MFA profile

#### Scenario: Two factors
- **WHEN** a Response is issued for a session with password and one-time code
- **THEN** the authentication context is the REFEDS MFA profile and `amr` holds `pwd`, `otp` and `mfa`

### Requirement: The assertion is limited to its audience and a short time
The assertion SHALL name the service provider's entity ID as its audience, the ACS URL as the bearer confirmation recipient, and the session index of the user's session. Its conditions SHALL be valid from 30 seconds before issue until five minutes after.

#### Scenario: Audience and validity
- **WHEN** a Response is issued to a service provider
- **THEN** the assertion's audience is that provider's entity ID and its `NotOnOrAfter` is in the future

#### Scenario: Validity window and recipient
- **WHEN** an assertion is built with the default lifetime
- **THEN** `NotBefore` is 30 seconds before issue, `NotOnOrAfter` is five minutes after, and the subject confirmation's recipient is the ACS URL

### Requirement: Failures are reported with a status and no assertion
When the sign-in cannot be completed for a reason the service provider should hear about, the system SHALL post a Response with a non-success status, addressed to the request, and without an assertion.

#### Scenario: Error response
- **WHEN** an error Response is built for a request with a top-level and a second-level status
- **THEN** it carries both status codes, `InResponseTo` the request, the ACS URL as `Destination`, and no assertion

### Requirement: Signed requests can be required per service provider
When a service provider is set to require signed requests, the system MUST refuse an unsigned AuthnRequest or LogoutRequest from it on either binding. When the setting is off, unsigned requests SHALL be accepted, and a signature that is present MUST still be verified.

#### Scenario: Unsigned Redirect request when required
- **GIVEN** a service provider that requires signed requests
- **WHEN** an unsigned AuthnRequest arrives on the Redirect binding
- **THEN** the response is 400 "Unsigned request"

#### Scenario: Unsigned POST request when required
- **GIVEN** a service provider that requires signed requests
- **WHEN** an unsigned AuthnRequest arrives on the POST binding
- **THEN** the response is 400

#### Scenario: Unsigned request when not required
- **GIVEN** a service provider that does not require signed requests
- **WHEN** an unsigned AuthnRequest arrives
- **THEN** it is accepted

#### Scenario: Invalid signature when not required
- **GIVEN** a service provider with a certificate that does not require signed requests
- **WHEN** an AuthnRequest arrives with a signature that does not verify
- **THEN** the response is 400

### Requirement: The key always comes from the service provider's configuration
The system MUST verify signatures only with the certificate registered for the service provider. It MUST ignore any key or certificate carried in the message. A signed message from a provider with no certificate, or with a certificate that cannot be parsed, MUST NOT be accepted.

#### Scenario: Key in the message is ignored
- **GIVEN** a message signed by an attacker's key that carries the attacker's certificate in `KeyInfo`
- **WHEN** it is verified against the service provider's registered certificate
- **THEN** verification fails

#### Scenario: Signed by another key
- **GIVEN** a service provider with a registered certificate
- **WHEN** a request signed with a different key arrives on either binding
- **THEN** the response is 400 saying the signature is invalid

#### Scenario: Signed message, no certificate registered
- **WHEN** a signed message is verified for a service provider with no certificate
- **THEN** verification fails

#### Scenario: Unparsable certificate registered
- **GIVEN** a service provider whose registered certificate cannot be parsed
- **WHEN** a request from it arrives
- **THEN** the response is 500 "SP certificate invalid"

### Requirement: Redirect binding signatures cover the query as sent
On the Redirect binding the system SHALL verify the `Signature` parameter over `SAMLRequest` (or `SAMLResponse`), then `RelayState` when present, then `SigAlg`, using the percent-encoded bytes exactly as received, whatever their order in the URL. It SHALL accept RSA with SHA-1, SHA-256 and SHA-512 and ECDSA with SHA-256, SHA-384 and SHA-512. The key type MUST match the declared algorithm.

#### Scenario: Valid RSA and ECDSA signatures
- **WHEN** a query signed with any of the six supported algorithms by the registered key is verified
- **THEN** it is reported as signed and valid

#### Scenario: Tampered message or RelayState
- **GIVEN** a validly signed query
- **WHEN** the message is altered, or `RelayState` is changed, added or removed
- **THEN** verification fails

#### Scenario: Parameters reordered
- **GIVEN** a validly signed query
- **WHEN** its parameters are reordered or unrelated parameters are added
- **THEN** verification succeeds

#### Scenario: Sender's own percent-encoding
- **GIVEN** a query signed over lower-case percent-escapes
- **WHEN** it is verified as sent
- **THEN** verification succeeds, and it fails when the same values are re-encoded differently

#### Scenario: Unsupported, missing or mismatched algorithm
- **WHEN** a query carries a `Signature` with an unsupported `SigAlg`, with no `SigAlg`, with a `SigAlg` other than the one used to sign, or with an RSA algorithm against an EC certificate (or the reverse)
- **THEN** verification fails and the query is not treated as unsigned

#### Scenario: Malformed signature value
- **WHEN** a query carries a `Signature` that is empty, truncated or not base64
- **THEN** verification fails

#### Scenario: Request presented as a response
- **GIVEN** a signed `SAMLRequest` query
- **WHEN** the parameter is renamed to `SAMLResponse`
- **THEN** verification fails

### Requirement: The message processed is the message that was verified
On the Redirect binding, the message, RelayState and signature the system verifies MUST be the ones it then acts on. The system MUST identify query parameters by their percent-decoded names. A signed query MUST be refused when `SAMLRequest`, `SAMLResponse`, `RelayState`, `SigAlg` or `Signature` appears more than once under any spelling, or when it carries both a `SAMLRequest` and a `SAMLResponse`. A signed query without such ambiguity SHALL verify as before.

#### Scenario: Unambiguous signed query
- **GIVEN** a query signed by the service provider's key, with each parameter once
- **WHEN** it is verified, with or without unrelated extra parameters
- **THEN** it is reported as signed and valid

#### Scenario: Duplicate parameter
- **GIVEN** a validly signed query
- **WHEN** a second `SAMLRequest`, `RelayState`, `SigAlg` or `Signature` is added, before or after the signed one
- **THEN** verification fails

#### Scenario: Percent-encoded parameter name
- **GIVEN** a validly signed query
- **WHEN** a forged message is added under the name `SAMLReques%74`, which decodes to `SAMLRequest`, ahead of the signed one
- **THEN** verification fails

#### Scenario: Percent-encoded RelayState name
- **GIVEN** a query signed without a RelayState
- **WHEN** a `RelayStat%65` parameter is added
- **THEN** verification fails

#### Scenario: Request and response in one query
- **GIVEN** a validly signed `SAMLRequest` query
- **WHEN** a `SAMLResponse` parameter is added
- **THEN** verification fails

#### Scenario: Forged AuthnRequest at the sign-on endpoint
- **GIVEN** a service provider that requires signed requests, and a validly signed AuthnRequest URL from it
- **WHEN** the URL is sent to `/saml/sso` with a forged AuthnRequest added as `SAMLReques%74`
- **THEN** the response is 400 "Request signature invalid" and no sign-in is started

#### Scenario: Forged LogoutRequest at the logout endpoint
- **GIVEN** a user signed in at a service provider that requires signed requests, and a validly signed LogoutRequest URL from it that names no session
- **WHEN** the URL is sent to `/saml/slo` with a forged LogoutRequest for that user added as `SAMLReques%74`
- **THEN** the response is 400 "Logout request signature invalid" and the user's session still exists

### Requirement: POST binding signatures are enveloped signatures on the root
On the POST binding the system SHALL verify an enveloped XML signature. The only signature it accepts MUST be a direct child of the message's root element and MUST reference the root's own ID. The root MUST have an ID, and that ID MUST appear only once in the document. The signature MUST use the enveloped-signature transform, and exactly one `SignedInfo`, `Reference` and `SignatureValue`.

#### Scenario: Valid signature
- **GIVEN** a service provider that requires signed requests
- **WHEN** an AuthnRequest or LogoutRequest signed by its key arrives on the POST binding
- **THEN** it is accepted

#### Scenario: Signed content changed
- **GIVEN** a validly signed message
- **WHEN** an attribute or element of the signed content is changed, added or removed
- **THEN** verification fails

#### Scenario: Signature wrapping
- **GIVEN** a validly signed element
- **WHEN** it is moved inside a forged root, or the signature references an ID other than the root's, or the signature is not a direct child of the root
- **THEN** verification fails

#### Scenario: Duplicate ID
- **GIVEN** a validly signed message
- **WHEN** another element is given the same ID as the root, in any spelling of the attribute name
- **THEN** verification fails

#### Scenario: Malformed signature structure
- **WHEN** a signature has no or several `SignedInfo`, `Reference`, `SignatureValue` or `Transforms` elements, lacks the enveloped-signature transform, or the document has two signatures on the root
- **THEN** verification fails

### Requirement: Only listed XML signature algorithms are accepted
The system SHALL accept RSA and ECDSA signatures with SHA-1, SHA-256, SHA-384 or SHA-512 digests as implemented, canonicalised with Canonical XML 1.0 or Exclusive Canonical XML, with or without comments. Any other signature, digest, canonicalization or transform algorithm, including HMAC, MUST be refused.

#### Scenario: Supported algorithms
- **WHEN** messages signed by hand with each supported signature, digest and canonicalization algorithm are verified
- **THEN** they verify

#### Scenario: Unsupported algorithm
- **WHEN** a signature declares RSA-MD5, HMAC-SHA1, an unknown digest, an unknown canonicalization or an XPath transform
- **THEN** verification fails

#### Scenario: Vectors from an independent signer
- **WHEN** messages signed by an independent XML signature implementation are verified
- **THEN** valid ones verify and tampered or wrapped ones fail

### Requirement: Canonicalization matches the standard
The system's canonicalization of a received message MUST produce the same bytes as a reference implementation, so that a correctly signed message is never refused because of how it was serialised. A literal tab, line feed or carriage return inside an attribute value SHALL be read as a space, and the same characters written as character references SHALL keep their value.

#### Scenario: Agreement with a reference implementation
- **WHEN** documents covering namespaces, default namespaces, comments, escaping, inclusive prefix lists and literal whitespace in attribute values are canonicalised
- **THEN** the output equals the output of libxml2 for the same algorithm

#### Scenario: Literal tab or newline in an attribute value
- **GIVEN** a message with a literal tab or newline inside an attribute value, signed by a standard implementation
- **WHEN** it is verified
- **THEN** it verifies

#### Scenario: Literal whitespace in every position
- **WHEN** an element with literal tabs, line feeds, carriage returns and CR LF pairs in double-quoted and single-quoted attribute values, on prefixed and unprefixed attributes, is canonicalised
- **THEN** each literal character is a space in the output, a CR LF pair is one space, and text content between elements is unchanged

#### Scenario: Whitespace written as a character reference
- **WHEN** an attribute value contains `&#9;`, `&#10;` or `&#13;`
- **THEN** the canonical form keeps the tab, line feed or carriage return, written as `&#x9;`, `&#xA;` or `&#xD;`

#### Scenario: Reference swapped for a literal after signing
- **GIVEN** a message signed with a line feed written as a character reference in an attribute of the signed content
- **WHEN** the reference is replaced by a literal line feed and the message is verified
- **THEN** verification fails

#### Scenario: Independently signed message with literal whitespace
- **GIVEN** a message signed by an independent XML signature implementation, with literal tabs and line breaks in attributes of the signed content and of `SignedInfo`
- **WHEN** it is verified
- **THEN** it verifies, and it fails once the content is tampered with

### Requirement: Messages with a DTD are never parsed
The system MUST refuse any SAML message that contains a document type declaration, before signature verification.

#### Scenario: DTD in a signed message
- **WHEN** a message containing `<!DOCTYPE` is parsed
- **THEN** parsing fails

### Requirement: Assertions are encrypted when the service provider asks for it
When "encrypt assertions" is on for a service provider, the system SHALL sign the assertion, encrypt it, and place it in the Response as an `EncryptedAssertion`. The plain assertion MUST NOT appear in the Response. When "sign response" is also on, the Response SHALL be signed after encryption.

#### Scenario: Encrypted assertion
- **GIVEN** a service provider with encryption on and an encryption certificate
- **WHEN** a Response is issued
- **THEN** it contains an `EncryptedAssertion` and no plain `Assertion`, and decrypting with the provider's private key yields a signed assertion for the user

#### Scenario: Signed Response around an encrypted assertion
- **GIVEN** a service provider with encryption and "sign response" on
- **WHEN** a Response is issued
- **THEN** the Response signature verifies over the encrypted form

### Requirement: Supported encryption algorithms
The system SHALL encrypt the assertion with AES-256-GCM, AES-128-GCM, AES-256-CBC or AES-128-CBC as configured, and transport the content key with RSA-OAEP (MGF1 with SHA-1, or the XML Encryption 1.1 form), declaring both algorithms in the message. The defaults SHALL be AES-256-GCM and RSA-OAEP with MGF1-SHA1. Each encryption MUST use a fresh key and IV.

#### Scenario: Every combination
- **WHEN** a Response is issued for each of the four content algorithms with each of the two key transports
- **THEN** the declared algorithms match the configuration and the assertion decrypts with the provider's key

#### Scenario: Defaults and freshness
- **WHEN** the same assertion is encrypted twice without naming algorithms
- **THEN** AES-256-GCM and RSA-OAEP-MGF1P are used and the two ciphertexts differ

#### Scenario: Decryptable by an independent implementation
- **WHEN** an encrypted Response is decrypted with an independent implementation and the provider's private key
- **THEN** the assertion is recovered and its signature verifies

### Requirement: The encryption certificate
The system SHALL encrypt to the service provider's encryption certificate, or to its signing certificate when no separate one is configured. The certificate MUST hold an RSA key.

#### Scenario: Unsupported key or algorithm
- **WHEN** encryption is attempted with a certificate that holds no RSA key, or with an unknown content or key-transport algorithm
- **THEN** it fails with an error

### Requirement: A response is never sent unencrypted by mistake
When encryption is on and no usable certificate is configured, the system MUST NOT send a Response. It SHALL show a 500 error page instead.

#### Scenario: Encryption on without a certificate
- **GIVEN** a service provider with encryption on and no certificate
- **WHEN** a signed-in user starts a sign-in to it
- **THEN** the response is 500 saying no encryption certificate is configured, and no `SAMLResponse` is posted

### Requirement: Encrypted identifier settings
A service provider SHALL have two settings, "encrypt NameID" and "encrypt attributes", off by default, settable in the configuration file and the admin form. They MUST use the provider's encryption certificate (or its signing certificate when none is set) and its configured content and key-transport algorithms. Turning either on without a usable RSA certificate MUST be refused.

#### Scenario: Settings stored
- **GIVEN** a configuration with a service provider with `encrypt_nameid` and `encrypt_attributes` on and an encryption certificate
- **WHEN** the server starts, and an administrator later turns both off in the admin form
- **THEN** the stored service provider first has both settings on, then both off, with `msg=saved`

#### Scenario: Setting on without a certificate
- **WHEN** an administrator saves a service provider with "encrypt NameID" on and no certificate, or the configuration file has such a provider
- **THEN** the form gets 400 naming the missing encryption certificate and nothing is saved, or the server refuses to start naming the provider

### Requirement: The NameID can be sent encrypted
When "encrypt NameID" is on, the assertion's Subject SHALL carry an `EncryptedID` instead of a `NameID`, holding the NameID the provider would otherwise receive, with its format, encrypted to the provider's certificate. The plain NameID value MUST NOT appear in the Response. The assertion signature SHALL cover the encrypted form.

#### Scenario: Encrypted NameID
- **GIVEN** a service provider with "encrypt NameID" on, the email format, and a user with email `alice@example.test`
- **WHEN** a Response is issued
- **THEN** the Subject has an `EncryptedID` and no `NameID`, the text `alice@example.test` does not occur in the Response, the assertion signature verifies, and decrypting the `EncryptedID` with the provider's key yields a `NameID` with the email format and `alice@example.test`

#### Scenario: Setting off
- **GIVEN** a service provider with an encryption certificate and "encrypt NameID" off
- **WHEN** a Response is issued
- **THEN** the Subject has a plain `NameID` and no `EncryptedID`

### Requirement: Attributes can be sent encrypted
When "encrypt attributes" is on, each attribute of the assertion SHALL be sent as its own `EncryptedAttribute` holding that `Attribute` with all its values, encrypted to the provider's certificate. No attribute name or value MUST appear in the clear, and each encrypted element MUST use its own content key.

#### Scenario: Encrypted attributes
- **GIVEN** a service provider with "encrypt attributes" on and a user with an email address and two groups
- **WHEN** a Response is issued
- **THEN** the AttributeStatement holds only `EncryptedAttribute` elements, one per attribute, no `Attribute` element and no attribute value occur in the clear, the encrypted keys of any two elements differ, and decrypting each yields the attributes a provider without the setting gets, with both groups as values of one attribute

#### Scenario: Attributes in the clear when off
- **GIVEN** a service provider with "encrypt NameID" on and "encrypt attributes" off
- **WHEN** a Response is issued
- **THEN** the attributes are plain `Attribute` elements and only the NameID is encrypted

### Requirement: Encrypted identifiers combine with assertion encryption
The two settings and "encrypt assertions" SHALL be independent. With assertion encryption also on, the signed assertion holding the encrypted identifiers MUST itself be encrypted, and nothing of the assertion MUST appear in the clear. All encrypted elements SHALL use the provider's configured algorithms.

#### Scenario: Nested encryption
- **GIVEN** a service provider with all three settings on, AES-128-CBC and RSA-OAEP with SHA-256
- **WHEN** a Response is issued
- **THEN** it holds only an `EncryptedAssertion`; decrypting it yields a signed assertion with an `EncryptedID` and `EncryptedAttribute`s; every `EncryptedData` declares AES-128-CBC and every `EncryptedKey` RSA-OAEP; and each decrypts with the provider's key

#### Scenario: Certificate missing at sign-in
- **GIVEN** a stored service provider with "encrypt attributes" on whose certificate was removed or cannot be parsed
- **WHEN** a signed-in user starts a sign-in to it
- **THEN** the response is 500 saying no encryption certificate is configured, and no `SAMLResponse` is posted

### Requirement: Faults still apply with encrypted identifiers
With encrypted identifiers on, the service provider's fault SHALL still break the Response in the chosen way. Under `bad_signature` the assertion signature MUST fail while every encrypted element still decrypts; under the other faults the signatures MUST stay valid.

#### Scenario: Bad signature with an encrypted NameID
- **GIVEN** a service provider with "encrypt NameID" on and the `bad_signature` fault, with and without "sign response"
- **WHEN** a Response is issued
- **THEN** the assertion signature does not verify, the Response signature (when present) does not verify, and the `EncryptedID` decrypts to the user's NameID

#### Scenario: Wrong audience with encrypted identifiers
- **GIVEN** a service provider with both settings on and the `wrong_audience` fault
- **WHEN** a Response is issued
- **THEN** the audience is not the provider's entity ID and the assertion signature verifies

### Requirement: Logout requests to the service provider use the encrypted NameID
When "encrypt NameID" is on for a service provider, every LogoutRequest the system sends to it SHALL carry the NameID that provider was given as an `EncryptedID` encrypted to its certificate, on either binding, and no plain `NameID`.

#### Scenario: Encrypted NameID in an IdP LogoutRequest
- **GIVEN** a user signed in at a provider with "encrypt NameID" on and a Redirect logout URL
- **WHEN** the browser requests `/logout`
- **THEN** the LogoutRequest has an `EncryptedID` and no `NameID`, its query signature verifies, and the `EncryptedID` decrypts with the provider's key to the NameID in the user's assertion

#### Scenario: Plain NameID when the setting is off
- **GIVEN** a user signed in at a provider with "encrypt NameID" off and a POST logout URL
- **WHEN** the browser requests `/logout`
- **THEN** the LogoutRequest carries a plain `NameID` and no `EncryptedID`

### Requirement: Logout requests from a service provider may carry an encrypted NameID
A LogoutRequest at the single logout endpoint MAY carry an `EncryptedID` encrypted to the identity provider's certificate. After the signature checks, the system SHALL decrypt it with its own key and match sessions on the result as for a plain NameID. A request with both forms, an undecryptable one, or an unaccepted algorithm MUST get 400 and end no session.

#### Scenario: Encrypted NameID accepted
- **GIVEN** a user signed in at a service provider
- **WHEN** the provider sends a signed LogoutRequest whose `EncryptedID` holds the user's NameID encrypted to the IdP certificate, with the session's SessionIndex
- **THEN** the session no longer exists and the provider receives a signed `Success` LogoutResponse

#### Scenario: Encrypted to another key
- **WHEN** a LogoutRequest carries an `EncryptedID` whose key is encrypted to a certificate that is not the IdP's
- **THEN** the response is 400 "Invalid logout request" saying the NameID could not be decrypted, and the session stays

#### Scenario: Unsupported key transport
- **WHEN** a LogoutRequest carries an `EncryptedID` whose key transport is `rsa-1_5`
- **THEN** the response is 400 naming the algorithm and the accepted ones, and the session stays

#### Scenario: Both NameID and EncryptedID
- **WHEN** a LogoutRequest carries both a `NameID` and an `EncryptedID`
- **THEN** the response is 400 and the session stays

#### Scenario: Ciphertext changed after signing
- **GIVEN** a provider with a registered certificate
- **WHEN** its signed LogoutRequest arrives with the `EncryptedID` ciphertext changed after signing
- **THEN** the response is 400 saying the signature is invalid, and the session stays

#### Scenario: Decrypted content that is not a NameID
- **WHEN** an `EncryptedID` decrypts to an element other than a single `NameID`, or to content with a document type declaration
- **THEN** the response is 400 and the session stays

### Requirement: The identity provider's encryption key can be published
When `saml.publish_encryption_key` is on, the metadata SHALL carry a second key descriptor marked for encryption, with the identity provider's certificate and the content and key-transport algorithms it accepts. When it is off, which is the default, the metadata MUST carry only the signing key descriptor.

#### Scenario: Encryption key published
- **GIVEN** `saml.publish_encryption_key` on
- **WHEN** a client reads `/saml/metadata`
- **THEN** it has a `KeyDescriptor` with `use="encryption"` holding the signing certificate, listing AES-256-GCM, AES-128-GCM, AES-256-CBC, AES-128-CBC, `rsa-oaep-mgf1p` and `xmlenc11#rsa-oaep`, and no `rsa-1_5`

#### Scenario: Not published by default
- **GIVEN** a configuration without `saml.publish_encryption_key`
- **WHEN** a client reads `/saml/metadata`
- **THEN** it has exactly one `KeyDescriptor`, with `use="signing"`

### Requirement: Encrypted identifiers interoperate with an independent implementation
Encrypted NameIDs and attributes produced by the system SHALL decrypt with an independent XML Encryption implementation for every supported algorithm combination, and `EncryptedID`s produced by an independent implementation SHALL be decrypted by the system.

#### Scenario: Decrypted independently
- **WHEN** Responses with encrypted NameIDs and attributes, with and without assertion encryption, for AES-GCM and AES-CBC with both key transports, are decrypted with an independent implementation and the provider's private key
- **THEN** each `EncryptedID` yields the expected `NameID`, each `EncryptedAttribute` an `Attribute`, and the assertion signature verifies over the encrypted form

#### Scenario: Independently encrypted EncryptedID
- **GIVEN** LogoutRequests whose `EncryptedID` was produced and signed by an independent implementation, with the `EncryptedKey` inside the `EncryptedData` and as a sibling of it
- **WHEN** the system decrypts them with the IdP key
- **THEN** each yields the expected NameID, and one whose ciphertext was altered fails to decrypt

### Requirement: IdP metadata is served at a fixed URL
The system SHALL serve SAML metadata at `GET /saml/metadata` with content type `application/samlmetadata+xml`. The entity ID SHALL be the configured issuer. With the `download` query parameter the response SHALL be offered as the file `idp-metadata.xml` with identical content.

#### Scenario: Metadata document
- **WHEN** a client requests `GET /saml/metadata`
- **THEN** the response is 200 with content type `application/samlmetadata+xml`, no `Content-Disposition`, and an entity ID equal to the issuer

#### Scenario: Download
- **WHEN** a client requests `GET /saml/metadata?download`
- **THEN** the response has `Content-Disposition: attachment; filename="idp-metadata.xml"` and the same body

### Requirement: Metadata describes endpoints, formats and the signing key
The metadata SHALL advertise the single sign-on service at `<issuer>/saml/sso` and the single logout service at `<issuer>/saml/slo`, each for the HTTP-Redirect and HTTP-POST bindings; the NameID formats email, persistent, transient and unspecified; and the certificate whose key signs assertions. It SHALL state that signed AuthnRequests are not required.

#### Scenario: Endpoints and certificate
- **WHEN** a client reads the metadata
- **THEN** it contains the SSO location `<issuer>/saml/sso`, the SLO location `<issuer>/saml/slo`, and the signing certificate in base64

#### Scenario: Bindings and NameID formats
- **WHEN** metadata is built for an IdP with SSO and SLO URLs
- **THEN** each service is listed for HTTP-Redirect and then HTTP-POST, the four NameID formats are listed, and `WantAuthnRequestsSigned` is `false`

#### Scenario: No logout URL (metadata)
- **WHEN** metadata is built without a single logout URL
- **THEN** it contains no `SingleLogoutService`

### Requirement: Logout messages arrive at one endpoint on both bindings
The system SHALL accept LogoutRequests and LogoutResponses at `/saml/slo` with the HTTP-Redirect and HTTP-POST bindings. Other methods MUST get 405. A message that cannot be decoded or parsed, or whose root is the wrong element, MUST get 400, and a LogoutRequest from an unregistered issuer MUST get 400 "Unknown service provider".

#### Scenario: Other method (logout)
- **WHEN** a client sends `DELETE /saml/slo`
- **THEN** the response is 405

#### Scenario: Malformed logout request
- **WHEN** `/saml/slo` receives no message, a `SAMLRequest` that is not valid base64, or one whose root is not a LogoutRequest, on either binding
- **THEN** the response is 400 "Invalid logout request"

#### Scenario: Malformed logout response
- **WHEN** `/saml/slo` receives a `SAMLResponse` that is not valid base64 or whose root is not a LogoutResponse, on either binding
- **THEN** the response is 400 "Invalid logout response"

#### Scenario: Unknown service provider (logout)
- **WHEN** a LogoutRequest names an issuer that is not registered
- **THEN** the response is 400 "Unknown service provider"

### Requirement: A service provider can end the user's session
On a valid LogoutRequest the system SHALL end the session it identifies and answer the service provider with a signed LogoutResponse at its logout URL, on its configured binding, with `InResponseTo` the request and the request's RelayState. When no session matches, the system SHALL still answer `Success`. When the service provider has no logout URL, the system SHALL show a "Signed out" page instead.

#### Scenario: Session ended and answered
- **GIVEN** a user signed in at a service provider that has a logout URL
- **WHEN** that provider sends a LogoutRequest for the user with a RelayState
- **THEN** the session no longer exists, and the browser is sent to the provider's logout URL with a signed `Success` LogoutResponse, `InResponseTo` the request and the same RelayState

#### Scenario: No matching session
- **WHEN** a valid LogoutRequest names a NameID and SessionIndex that match no session
- **THEN** the provider receives a signed `Success` LogoutResponse

#### Scenario: Initiator without a logout URL
- **GIVEN** a service provider with no logout URL
- **WHEN** it sends a LogoutRequest that ends a session
- **THEN** the response is a 200 "Signed out" page

### Requirement: A LogoutRequest ends only the session it names
The system MUST end a session only when the request's NameID is the one that session gave this service provider. A request carrying a SessionIndex SHALL be matched by that index, whichever browser delivers it, and MUST NOT fall back to the browser's own session. A request without a SessionIndex SHALL be matched against the browser's own session.

#### Scenario: By cookie with the right NameID
- **GIVEN** a browser signed in at a service provider
- **WHEN** it delivers that provider's LogoutRequest with the user's NameID and no SessionIndex
- **THEN** the session ends

#### Scenario: By cookie with another NameID
- **GIVEN** a browser signed in at a service provider
- **WHEN** it delivers a LogoutRequest naming a different NameID
- **THEN** the session stays

#### Scenario: By SessionIndex without cookies
- **GIVEN** a user signed in at a service provider
- **WHEN** a client without cookies delivers a LogoutRequest with the user's NameID and the session's SessionIndex
- **THEN** the session ends

#### Scenario: Wrong SessionIndex or wrong NameID
- **WHEN** a LogoutRequest carries the right NameID with another SessionIndex, or the right SessionIndex with another NameID
- **THEN** the session stays

#### Scenario: Delivered by another user's browser
- **GIVEN** two users signed in in different browsers
- **WHEN** the second user's browser delivers a LogoutRequest naming the first user's NameID and SessionIndex
- **THEN** the first user's session ends and the second user's stays

### Requirement: Logout at the identity provider reaches every service provider
When a session ends, the system SHALL send a signed LogoutRequest, naming the NameID that provider was given and the session's SessionIndex, to each other service provider that received an assertion in the session and has a logout URL: directly by SOAP when it has a SOAP logout URL, otherwise one after another through the browser. Providers with neither SHALL be skipped. The session MUST already be ended while this is in progress.

#### Scenario: Logout started at the identity provider
- **GIVEN** a user signed in at a service provider with a logout URL
- **WHEN** the browser requests `/logout`
- **THEN** the session no longer exists and the browser is redirected to the provider's logout URL with a signed LogoutRequest naming the user's NameID

#### Scenario: Logout started by one of several providers
- **GIVEN** a user signed in at three providers, one of which has no logout URL
- **WHEN** the first provider sends a LogoutRequest
- **THEN** the second provider receives a signed LogoutRequest on its configured binding, the third is skipped, and after the second answers the first receives its LogoutResponse

#### Scenario: Message signing per binding
- **WHEN** the system sends a logout message to a provider configured for HTTP-POST, or for HTTP-Redirect
- **THEN** the POST message carries an enveloped signature and the Redirect URL carries a `SigAlg` and `Signature` that verify with the metadata certificate

### Requirement: Answers are matched to the request that was sent
The system SHALL count a provider as signed out only when its LogoutResponse has `InResponseTo` the LogoutRequest it was sent, the provider as issuer, and status `Success`. A signature that is present MUST verify with the provider's certificate. An unsigned answer SHALL count only when the provider is not set to require signed requests. A LogoutResponse that belongs to no logout in progress SHALL get a plain "Signed out" page, and an answer MUST NOT be usable twice.

#### Scenario: Valid answers
- **WHEN** the provider answers with `Success`, unsigned or validly signed, on either binding
- **THEN** the final page lists the provider as signed out

#### Scenario: Answer signed with the wrong key
- **WHEN** the provider's answer carries a signature that does not verify, on either binding
- **THEN** the final page lists the provider as not confirmed

#### Scenario: Unsigned answer when signatures are required
- **GIVEN** a provider set to require signed requests
- **WHEN** it answers with an unsigned `Success`, on either binding
- **THEN** the final page lists the provider as not confirmed

#### Scenario: Signed answer when signatures are required
- **GIVEN** a provider set to require signed requests
- **WHEN** it answers with a validly signed `Success`, on either binding
- **THEN** the final page lists the provider as signed out

#### Scenario: Answer for another request, from another issuer, or with a failure status
- **WHEN** the answer's `InResponseTo` names another request, its issuer is not the provider, or its status is not `Success`
- **THEN** the final page lists the provider as not confirmed

#### Scenario: Stray or replayed answer
- **WHEN** a LogoutResponse arrives with a RelayState that names no logout in progress, or after that logout finished
- **THEN** the response is a 200 "Signed out" page that lists no provider

### Requirement: The outcome is reported to whoever started the logout
When a service provider started the logout, its LogoutResponse SHALL carry `Success`, with the second-level status `PartialLogout` when any other provider did not confirm. When the logout started at the identity provider, the system SHALL show a page listing which providers were signed out and which did not confirm, or redirect to the OIDC `post_logout_redirect_uri` when a valid one was given.

#### Scenario: Another provider refuses
- **GIVEN** a user signed in at two providers
- **WHEN** the first starts a logout and the second answers with a failure status
- **THEN** the first receives `Success` with `PartialLogout`, `InResponseTo` its request and its RelayState

#### Scenario: Every provider confirms
- **WHEN** the first starts a logout and the second answers `Success`
- **THEN** the first receives `Success` without `PartialLogout`

#### Scenario: Not confirmed, started at the identity provider
- **GIVEN** a logout started at `/logout`
- **WHEN** the provider answers with a failure status
- **THEN** the final page is 200 and lists the provider as not confirmed

#### Scenario: OIDC logout with SAML providers
- **GIVEN** a user signed in at two SAML providers
- **WHEN** the browser requests `/logout` with a registered `post_logout_redirect_uri` and `state`
- **THEN** both providers are visited in turn with the same RelayState, and the browser is then redirected to that URI with the `state`

### Requirement: Logout messages are bounded
The system MUST refuse with 400 a logout message whose elements nest deeper than 128 levels, and a LogoutRequest whose ID is longer than 256 bytes or whose RelayState is longer than 8192 bytes, before it looks up a session. Refusing a nested message MUST take time proportional to its size, not to the square of its depth.

#### Scenario: Deeply nested request
- **GIVEN** a signed-in user with a session at a service provider
- **WHEN** `/saml/slo` receives on the Redirect binding a `SAMLRequest` whose elements nest 129 levels deep
- **THEN** the response is 400 "Invalid logout request" and the session still exists

#### Scenario: Large nested request refused quickly
- **WHEN** `/saml/slo` receives a deflated `SAMLRequest` of 256 KiB that consists of nested elements
- **THEN** the response is 400 "Invalid logout request" within one second

#### Scenario: LogoutRequest ID too long
- **GIVEN** a signed-in user with a session at a service provider
- **WHEN** that provider sends a LogoutRequest for the session whose ID is 257 bytes long
- **THEN** the response is 400 "Invalid logout request" and the session still exists

#### Scenario: Logout RelayState too long
- **GIVEN** a signed-in user with a session at a service provider
- **WHEN** that provider sends a valid LogoutRequest for the session with a RelayState of 8193 bytes
- **THEN** the response is 400 and the session still exists

### Requirement: A service provider can have a SOAP logout URL
A service provider SHALL have an optional SOAP logout URL, settable in the configuration file, in the admin form and by metadata import. It MUST be an absolute `http` or `https` URL. Empty SHALL mean the provider is never contacted by SOAP. The front-channel logout URL and binding are independent of it.

#### Scenario: SOAP URL configured
- **GIVEN** a configuration with a service provider whose `slo_soap_url` is `https://sp.test/slo/soap`
- **WHEN** the server starts
- **THEN** the stored service provider has that SOAP logout URL and its front-channel logout settings are unchanged

#### Scenario: Invalid SOAP URL in the configuration
- **WHEN** a service provider's `slo_soap_url` is relative or uses a scheme other than `http` or `https`
- **THEN** loading fails naming the service provider and `slo_soap_url`

#### Scenario: SOAP URL in the admin form
- **WHEN** an administrator saves a service provider with SOAP logout URL `https://sp.test/slo/soap`, and then another with `ftp://sp.test/slo`
- **THEN** the first is stored with that URL, and the second gets 400 naming the SOAP logout URL and is not saved

### Requirement: Metadata advertises the SOAP logout endpoint
When the identity provider has a single logout URL, its metadata SHALL also list a single logout service with the SOAP binding at `<issuer>/saml/slo/soap`, after the HTTP-Redirect and HTTP-POST entries.

#### Scenario: SOAP endpoint in metadata
- **WHEN** a client reads `/saml/metadata`
- **THEN** it lists `SingleLogoutService` entries for HTTP-Redirect and HTTP-POST at `<issuer>/saml/slo`, then one for `urn:oasis:names:tc:SAML:2.0:bindings:SOAP` at `<issuer>/saml/slo/soap`

#### Scenario: No logout URL (SOAP logout)
- **WHEN** metadata is built without a single logout URL
- **THEN** it contains no `SingleLogoutService`, for any binding

### Requirement: Imported metadata sets the SOAP URL only when SOAP is the only logout endpoint
When pasted service provider metadata lists a SOAP single logout service and no HTTP-Redirect or HTTP-POST one, the system SHALL store its location as the SOAP logout URL. When the metadata also lists a front-channel logout service, the SOAP logout URL MUST stay empty.

#### Scenario: SOAP-only logout endpoint
- **WHEN** an administrator pastes metadata whose only logout endpoint uses the SOAP binding
- **THEN** the service provider is created with that location as its SOAP logout URL and no front-channel logout URL

#### Scenario: Front-channel and SOAP endpoints
- **WHEN** an administrator pastes metadata with an HTTP-Redirect and a SOAP logout endpoint
- **THEN** the front-channel logout URL is the Redirect location and the SOAP logout URL is empty

### Requirement: Ending a session notifies SOAP service providers directly
When a session ends at the identity provider, by `/logout` or by a LogoutRequest on any binding, the system SHALL POST a SOAP 1.1 envelope holding a signed LogoutRequest, with the NameID that provider was given and the session's SessionIndex, to each other participant that has a SOAP logout URL, one at a time, before the browser leaves the identity provider. The browser MUST NOT be sent to such a provider.

#### Scenario: Logout at the identity provider with a SOAP provider
- **GIVEN** a user signed in at a service provider with only a SOAP logout URL, which answers with a signed `Success`
- **WHEN** the browser requests `/logout`
- **THEN** the provider received one POST with content type `text/xml` and a `SOAPAction` header, holding a LogoutRequest whose signature verifies with the metadata certificate and that names the user's NameID and SessionIndex, and the browser gets the final page listing the provider as signed out

#### Scenario: Front-channel and SOAP providers in one logout
- **GIVEN** a user signed in at provider A (front channel), provider B (SOAP) and provider C (front channel)
- **WHEN** A sends a front-channel LogoutRequest and C answers `Success` through the browser
- **THEN** B received its SOAP LogoutRequest, the browser was sent to C only, and A receives `Success` without `PartialLogout`

#### Scenario: SOAP provider unreachable
- **GIVEN** a user signed in at a service provider whose SOAP logout URL refuses connections
- **WHEN** the browser requests `/logout`
- **THEN** the session no longer exists and the final page lists the provider as not confirmed

### Requirement: SOAP answers are checked like front-channel answers
A SOAP answer SHALL count as confirmed only when the HTTP status is 200 and the envelope's body holds exactly one LogoutResponse with `InResponseTo` the request sent, the provider as issuer and status `Success`. A signature that is present MUST verify with the provider's certificate; an unsigned answer MUST NOT count when the provider requires signed requests. A SOAP Fault MUST NOT count.

#### Scenario: Signed and unsigned answers
- **WHEN** a SOAP provider not set to require signed requests answers `Success` unsigned, and another answers `Success` signed with its registered key
- **THEN** the final page lists both as signed out

#### Scenario: Wrong key, unsigned when required, or wrong InResponseTo
- **WHEN** a SOAP provider answers with a signature by another key, or unsigned while it requires signed requests, or with `InResponseTo` naming another request
- **THEN** the final page lists it as not confirmed

#### Scenario: SOAP Fault or HTTP error
- **WHEN** a SOAP provider answers with a SOAP Fault, with HTTP status 500, or with a body that is not a SOAP envelope
- **THEN** the final page lists it as not confirmed

### Requirement: Outgoing SOAP calls are bounded
The system SHALL contact only the SOAP logout URL stored for the provider, never an address taken from a message. Each call MUST time out after 5 seconds, MUST NOT follow redirects, and MUST stop reading an answer after 1 MiB; each of these counts as not confirmed.

#### Scenario: Redirect not followed
- **GIVEN** a SOAP provider whose endpoint answers 302 to a second test server
- **WHEN** the browser requests `/logout`
- **THEN** the second server receives no request and the provider is listed as not confirmed

#### Scenario: Slow or oversized answer
- **WHEN** a SOAP provider does not answer within 5 seconds, or answers with more than 1 MiB
- **THEN** the logout finishes, the provider is listed as not confirmed, and the session no longer exists

### Requirement: Revoking a session notifies SOAP service providers
When an administrator revokes a session, all of a user's sessions are revoked or signed out everywhere, or a user is disabled or deleted through the admin pages or the test API, the system SHALL send the SOAP LogoutRequest to every participant of that session with a SOAP logout URL. The revocation, disabling or deletion MUST succeed whatever the providers answer, and front-channel providers MUST NOT be contacted.

#### Scenario: Revocation reaches a SOAP provider
- **GIVEN** a user signed in at a SOAP provider and a front-channel provider
- **WHEN** an administrator revokes the user's session
- **THEN** the SOAP provider received a signed LogoutRequest for the user, the front-channel provider received nothing, and the admin is redirected with `msg=revoked`

#### Scenario: Revocation with an unreachable provider
- **GIVEN** a user signed in at a SOAP provider whose endpoint refuses connections
- **WHEN** an administrator revokes the user's session
- **THEN** the session no longer exists and the admin is redirected with `msg=revoked`

#### Scenario: Revoking all of a user's sessions reaches a SOAP provider
- **GIVEN** `alice` signed in at a SOAP provider and a front-channel provider
- **WHEN** the test API revokes `alice`'s sessions
- **THEN** the SOAP provider received a signed LogoutRequest for `alice`, the front-channel provider received nothing, and the answer lists the SOAP provider's entity ID under `soap.confirmed`

#### Scenario: Unreachable SOAP provider during a revocation of all sessions
- **GIVEN** `alice` signed in at a SOAP provider whose endpoint refuses connections
- **WHEN** an administrator revokes all of `alice`'s sessions
- **THEN** her session no longer exists and the administrator is redirected with `msg=sessions-revoked-unconfirmed`

#### Scenario: Disabled user's sessions reach a SOAP provider
- **GIVEN** `alice` signed in at a SOAP provider and a front-channel provider
- **WHEN** an administrator saves `alice` as disabled
- **THEN** the SOAP provider received a signed LogoutRequest for `alice`, the front-channel provider received nothing, and the browser is redirected with `msg=saved`

#### Scenario: Deleted user's sessions reach a SOAP provider
- **GIVEN** the test API on and `alice` signed in at a SOAP provider
- **WHEN** the test API deletes `alice`
- **THEN** the response is 200 and the SOAP provider received a signed LogoutRequest naming the NameID it was given for `alice`

#### Scenario: Unreachable SOAP provider when disabling
- **GIVEN** the test API on and `alice` signed in at a SOAP provider whose endpoint refuses connections
- **WHEN** the test API sets `disabled` to `true` for `alice`
- **THEN** the response is 200, `alice` is disabled and her session no longer exists

### Requirement: A service provider can end sessions over SOAP
The system SHALL accept a SOAP 1.1 envelope holding a LogoutRequest at `POST /saml/slo/soap`, without cookies, and answer in the HTTP response with status 200, content type `text/xml` and a SOAP envelope holding a signed LogoutResponse `InResponseTo` the request. When no session matches it SHALL still answer `Success`. Other methods MUST get 405.

#### Scenario: Session ended over SOAP
- **GIVEN** a user signed in at a service provider
- **WHEN** that provider POSTs a SOAP LogoutRequest with the user's NameID and SessionIndex, without cookies
- **THEN** the response is 200 `text/xml` with a LogoutResponse whose signature verifies with the metadata certificate, status `Success`, `InResponseTo` the request, and the session no longer exists

#### Scenario: No matching session over SOAP
- **WHEN** a valid SOAP LogoutRequest names a NameID and SessionIndex that match no session
- **THEN** the response is 200 with a signed `Success` LogoutResponse

#### Scenario: Other method on the SOAP endpoint
- **WHEN** a client sends `GET /saml/slo/soap`
- **THEN** the response is 405

### Requirement: A SOAP LogoutRequest ends only the sessions it names
A SOAP LogoutRequest with a SessionIndex SHALL end the session with that index only when its NameID is the one that session gave the requesting provider. Without a SessionIndex it SHALL end every session that gave this provider that NameID. Cookies MUST be ignored.

#### Scenario: Without a SessionIndex
- **GIVEN** a user signed in at a service provider in two browsers
- **WHEN** the provider POSTs a SOAP LogoutRequest with the user's NameID and no SessionIndex
- **THEN** both sessions no longer exist

#### Scenario: Wrong NameID or SessionIndex over SOAP
- **WHEN** a SOAP LogoutRequest carries the right SessionIndex with another NameID, or another provider's NameID without a SessionIndex
- **THEN** every session stays and the answer is `Success`

#### Scenario: Cookie ignored
- **GIVEN** a user signed in at a service provider
- **WHEN** a SOAP LogoutRequest naming another NameID is POSTed with the user's session cookie
- **THEN** the user's session stays

### Requirement: A SOAP-initiated logout reports what it could not reach
After ending a session for a SOAP LogoutRequest, the system SHALL send SOAP LogoutRequests to the session's other participants that have a SOAP logout URL. Participants that are not confirmed, or that have only a front-channel logout URL and so cannot be reached without a browser, MUST make the answer carry the second-level status `PartialLogout`.

#### Scenario: Other SOAP provider confirms
- **GIVEN** a user signed in at providers A and B, both with SOAP logout URLs, B answering `Success`
- **WHEN** A POSTs a SOAP LogoutRequest for the session
- **THEN** B received a signed LogoutRequest, and A's answer is `Success` without `PartialLogout`

#### Scenario: Front-channel provider in a SOAP logout
- **GIVEN** a user signed in at provider A (SOAP) and provider C with only a front-channel logout URL
- **WHEN** A POSTs a SOAP LogoutRequest for the session
- **THEN** the session no longer exists, C received nothing, and A's answer is `Success` with `PartialLogout`

### Requirement: SOAP LogoutRequest signatures
A SOAP LogoutRequest MUST carry an enveloped signature on the LogoutRequest element, verified with the provider's registered certificate under the same rules as the POST binding, whether or not the provider requires signed requests. An unsigned request, or one whose signature does not verify, MUST be refused: it MUST end no session and SHALL get a signed LogoutResponse with status `Requester` and `RequestDenied`.

#### Scenario: Signed SOAP request when required
- **GIVEN** a provider that requires signed requests and a user signed in there
- **WHEN** it POSTs a SOAP LogoutRequest signed with its registered key
- **THEN** the session no longer exists and the answer is `Success`

#### Scenario: Signed SOAP request when not required
- **GIVEN** a provider with a registered certificate that does not require signed requests, and a user signed in there
- **WHEN** it POSTs a SOAP LogoutRequest signed with its registered key
- **THEN** the session no longer exists and the answer is `Success`

#### Scenario: Unsigned SOAP request when required
- **GIVEN** a provider that requires signed requests and a user signed in there
- **WHEN** it POSTs an unsigned SOAP LogoutRequest
- **THEN** the answer is 200 with status `Requester` and second-level `RequestDenied`, and the session stays

#### Scenario: Unsigned SOAP request when not required
- **GIVEN** a provider that does not require signed requests, with or without a registered certificate, and a user signed in there
- **WHEN** anyone POSTs an unsigned SOAP LogoutRequest with the user's NameID and no SessionIndex
- **THEN** the answer is 200 with status `Requester` and second-level `RequestDenied`, and the session stays

#### Scenario: SOAP request signed by another key
- **WHEN** a SOAP LogoutRequest carries a signature by another key, with that key's certificate in `KeyInfo`
- **THEN** the answer has status `Requester` and `RequestDenied`, and the session stays

#### Scenario: Signature wrapping in a SOAP envelope
- **WHEN** a validly signed LogoutRequest is moved into the SOAP Header and the Body holds a second LogoutRequest with the same ID naming another user
- **THEN** the request is refused and neither user's session ends

### Requirement: Malformed SOAP messages get a SOAP Fault
The system MUST answer with HTTP 500 and a SOAP 1.1 Fault with faultcode `Client` when the body is larger than 256 KiB, is not XML, nests elements deeper than 128 levels, contains a document type declaration, is not a SOAP 1.1 Envelope, has no Body or a Body without exactly one LogoutRequest element, or names an unregistered issuer. A Header entry with `mustUnderstand="1"` MUST get faultcode `MustUnderstand`.

#### Scenario: Not a SOAP envelope
- **WHEN** the endpoint receives a bare LogoutRequest without an envelope, or an envelope whose Body holds an AuthnRequest
- **THEN** the response is 500 with a SOAP Fault whose faultcode is `Client`

#### Scenario: DTD in a SOAP message
- **WHEN** the endpoint receives an envelope containing `<!DOCTYPE`
- **THEN** the response is a SOAP Fault and no session ends

#### Scenario: Unknown issuer over SOAP
- **WHEN** a SOAP LogoutRequest names an issuer that is not registered
- **THEN** the response is a SOAP Fault saying the service provider is unknown

#### Scenario: Header that must be understood
- **WHEN** an envelope carries a Header entry with `mustUnderstand="1"`
- **THEN** the response is a SOAP Fault with faultcode `MustUnderstand` and no session ends

#### Scenario: Oversized SOAP body
- **WHEN** the endpoint receives a body of more than 256 KiB, even one that is otherwise a valid SOAP LogoutRequest
- **THEN** the response is 500 with a SOAP Fault whose faultcode is `Client` saying the message is too large, and no session ends

#### Scenario: Deeply nested SOAP body
- **WHEN** the endpoint receives an envelope whose elements nest 129 levels deep
- **THEN** the response is 500 with a SOAP Fault whose faultcode is `Client` saying the message is nested too deeply

### Requirement: SOAP messages interoperate with an independent implementation
SOAP LogoutRequests signed by an independent XML signature implementation SHALL be accepted, and the SOAP LogoutRequests and LogoutResponses the system sends SHALL verify with an independent implementation.

#### Scenario: Independently signed SOAP LogoutRequest
- **GIVEN** a SOAP LogoutRequest signed by an independent implementation with exclusive canonicalization, inside an envelope that declares extra namespaces
- **WHEN** it is verified
- **THEN** it verifies, and it fails once the NameID is changed

#### Scenario: Sent messages verified independently
- **WHEN** a SOAP LogoutRequest and a SOAP LogoutResponse produced by the system are checked with an independent XML signature implementation
- **THEN** both signatures verify, and verification fails once the NameID or status is changed

### Requirement: A LogoutRequest's expiry is always checked

A LogoutRequest from a service provider with a `NotOnOrAfter` attribute SHALL be refused when that time has passed by more than one minute, on every binding. The attribute SHALL be read as an `xs:dateTime`: with or without fractional seconds, and without a time zone as UTC. A value that is not an `xs:dateTime` SHALL be refused, never treated as no expiry.

#### Scenario: LogoutRequest with an unreadable expiry

- **GIVEN** alice with a session that signed her in to the service provider
- **WHEN** the provider sends a LogoutRequest for that session with `NotOnOrAfter` `tomorrow`
- **THEN** the answer is 400 naming `NotOnOrAfter`, and alice's session still exists

#### Scenario: Expired LogoutRequest without a time zone

- **GIVEN** alice with a session that signed her in to the service provider
- **WHEN** the provider sends a LogoutRequest for that session whose `NotOnOrAfter` is an hour ago in UTC, written without a time zone
- **THEN** the answer is 400 saying the request has expired, and alice's session still exists

#### Scenario: Valid LogoutRequest without a time zone

- **GIVEN** alice with a session that signed her in to the service provider
- **WHEN** the provider sends a LogoutRequest for that session whose `NotOnOrAfter` is an hour ahead in UTC, written without a time zone
- **THEN** the provider gets its LogoutResponse and alice's session has ended

### Requirement: A stored request answers only a registered ACS URL
The system MUST NOT send an answer of a stored SAML request (a Response or an error Response) to its ACS URL unless, when the answer is sent, the service provider still exists and that URL is still one of its ACS URLs. Otherwise the browser SHALL get a 400 page saying the ACS URL is no longer registered.

#### Scenario: A stored request answers only a registered ACS URL
- **GIVEN** an AuthnRequest of `http://sp.test/metadata` for the ACS URL `http://sp.test/old-acs`, waiting for sign-in
- **WHEN** `http://sp.test/old-acs` is removed from the service provider and `alice` then signs in
- **THEN** the response is 400 and no SAML Response is posted

### Requirement: A refused sign-out still logs out at the service providers
When a sign-out ends the session but refuses its return address (an unregistered `post_logout_redirect_uri`, or a profile's refused logout parameters), the system MUST tell the session's SAML service providers as in any other sign-out: SOAP providers directly, front-channel providers through the browser. The page explaining the refusal SHALL be the last step.

#### Scenario: Refused sign-out still logs out at the service providers
- **GIVEN** `alice` signed in at a SOAP service provider and at `http://sp.test/metadata` with a front-channel SLO URL
- **WHEN** her browser signs out at `/logout` with `client_id=web` and the unregistered `post_logout_redirect_uri` `http://evil.test/`
- **THEN** the SOAP provider gets a LogoutRequest, the browser is sent to `http://sp.test/slo` with a LogoutRequest, and after its answer the last page is a 400 saying why the browser was not sent back
