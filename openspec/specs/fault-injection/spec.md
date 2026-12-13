# fault-injection Specification

## Purpose
Deliberately broken responses, set per client or service provider, so apps can be tested for refusing bad tokens and assertions.

## Requirements
### Requirement: OIDC faults per client
When a client has a fault set, the system SHALL still complete the flow and issue tokens, broken in exactly the chosen way: `expired` (lifetime already over, negative `expires_in`), `wrong_audience` (`aud` is not the client, `azp` is), `wrong_issuer` (`iss` is not the issuer), `bad_signature` (signature does not verify), `missing_nonce` (no `nonce`), `wrong_nonce` (a different `nonce`). Everything else about the tokens MUST stay correct, and an unknown fault name MUST change nothing.

#### Scenario: No fault
- **WHEN** tokens are issued to a client without a fault
- **THEN** the ID token verifies and has the right issuer, audience, nonce and lifetime

#### Scenario: Expired tokens
- **GIVEN** a client with the `expired` fault
- **WHEN** tokens are issued
- **THEN** the ID and access tokens are validly signed and already expired, and `expires_in` is negative

#### Scenario: Wrong audience or issuer
- **WHEN** tokens are issued under `wrong_audience` or `wrong_issuer`
- **THEN** only `aud`, or only `iss`, differs from the correct value, and the signature verifies

#### Scenario: Invalid signature
- **WHEN** tokens are issued under `bad_signature`
- **THEN** neither the ID token nor the access token verifies with the published key

#### Scenario: Nonce faults
- **WHEN** tokens are issued under `missing_nonce` or `wrong_nonce`
- **THEN** the ID token has no `nonce`, or one that differs from the request's

#### Scenario: Unknown fault name
- **WHEN** a client's fault is a name the system does not know
- **THEN** the tokens are correct

### Requirement: The identity provider rejects its own faulty access tokens
An access token issued under `expired`, `wrong_issuer` or `bad_signature` MUST be refused by the userinfo endpoint like any other invalid token.

#### Scenario: Faulty access token at userinfo
- **WHEN** such a token is presented at `/userinfo`
- **THEN** the response is 401 `invalid_token`

### Requirement: SAML faults per service provider
When a service provider has a fault set, the system SHALL still deliver a Response, broken in exactly the chosen way: `expired` (validity window in the past), `wrong_audience`, `wrong_issuer`, `bad_signature` (content changed after signing, so the signature fails), `unsigned` (no signature on the Response or the assertion). Faults other than `bad_signature` and `unsigned` MUST leave the signatures valid.

#### Scenario: Expired assertion
- **WHEN** a Response is issued under `expired`
- **THEN** its conditions and subject confirmation ended in the past, and its signature verifies

#### Scenario: Wrong audience or issuer
- **WHEN** a Response is issued under `wrong_audience` or `wrong_issuer`
- **THEN** the audience, or the issuer of the Response and the assertion, is not the correct value, and the signature verifies

#### Scenario: Invalid signature
- **WHEN** a Response is issued under `bad_signature`, with or without "sign response"
- **THEN** a signature is present and does not verify

#### Scenario: Unsigned
- **WHEN** a Response is issued under `unsigned`, even with "sign response" on
- **THEN** neither the Response nor the assertion carries a signature

#### Scenario: Faults in the response builder
- **WHEN** the response builder is called with each fault
- **THEN** only the property named by the fault deviates from a correct Response
