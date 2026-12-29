# Development

For anyone changing their own copy: the project layout, how SAML signing works without an XML library, adding an emulation profile, and the tests. The workflow and rules are in [CLAUDE.md](../CLAUDE.md).

- [Project layout](#project-layout)
- [How SAML signing works without an XML library](#how-saml-signing-works-without-an-xml-library)
- [Adding an emulation profile](#adding-an-emulation-profile)
- [Tests](#tests)

## Project layout

```text
main.go                      entry point, TLS, graceful shutdown
Makefile                     optional shortcuts: build (with the release build's flags), test, check, release, image
internal/config              JSON config with defaults
internal/store               JSON-file store, PBKDF2 passwords
internal/jose                JWT signing and verification (RS256, PS256, ES256, RS384, RS512, ES384, EdDSA, HS256), JWKS, client JWK sets
internal/totp                RFC 6238
internal/cbor                minimal CBOR decoder (for WebAuthn)
internal/webauthn            registration + assertion verification
internal/saml                canonical XML builder, XML-DSig signing + verification (C14N), XML Encryption, logout messages, metadata
internal/qr                  QR code encoder (byte mode, EC level M, versions 1–20) → SVG
internal/server              login pipeline, OIDC, SAML, SCIM provisioning, emulation profiles, account + admin handlers
internal/server/web          embedded templates, CSS and JS
design-system/               design tokens and component styles the UI is built from (embedded in the binary)
tools/crosscheck             independent verification of SAML signatures, encryption, token signatures and QR codes
tools/examples.sh            runs the usage examples against this build
examples/                    usage examples, one per folder, checked by go test and run in CI
docs/                        user documentation, one page per topic, linked from README.md
```

## How SAML signing works without an XML library

XML-DSig normally needs a full exclusive-canonicalization implementation. As an IdP, we only sign XML we generate ourselves. So `internal/saml` emits markup that is *already* in exc-c14n form: sorted attributes, explicit end tags, canonical escaping, and namespace declarations exactly where exc-c14n puts them. The digested bytes are therefore identical to what a verifier computes. This was cross-checked against lxml's exclusive C14N with openssl signature verification. Encrypted assertions, NameIDs and attributes were cross-checked by decrypting with Python's `cryptography` package and then verifying the signature the same way, for every algorithm combination. The other direction, `EncryptedID`s that Python encrypted and signed, is among the vectors below. Tokens signed with RS256, PS256 and ES256, and the algorithm fault tokens, are checked with keys rebuilt from the JWKS by Python's `cryptography`. QR codes were cross-checked by decoding them with OpenCV.

Signature *verification* has to handle XML we didn't write, so it parses messages into a namespace-aware tree and implements C14N for real. It is tested against vectors signed independently by libxml2's C14N and Python's `cryptography` (`internal/saml/testdata/gen_vectors.py`). The vectors cover pretty-printed XML, comments, unused and default namespaces, `InclusiveNamespaces`, inclusive C14N with SHA-1, ECDSA, and .NET-style unprefixed `Signature` elements. Signature-wrapping attacks are tested too. LogoutRequests in SOAP envelopes, signed in place with exclusive and inclusive C14N and namespaces declared on the envelope, check verification of a signed element that is not the document root, and the SOAP messages IdPify sends are verified with lxml. Signed LogoutRequests with an `EncryptedID` encrypted to a test IdP key, in every accepted algorithm combination and both `EncryptedKey` placements, check the decryptor; an altered and an `rsa-1_5` one must be refused.

## Adding an emulation profile

A profile for another hosted provider is one OpenSpec change. It:

1. Adds `internal/server/profile_<name>.go` with the profile struct, the settings struct under `emulate.<name>` with its validation, and the name in the accepted `emulate.profile` values.
2. States the issuer, and whether root discovery changes (as Auth0's trailing slash does).
3. Lists every route as a literal pattern and passes the route-table test (`TestProfileRoutesLiteral`). A path that clashes with a root path gets a parameter hook in the root handler, never a second registration.
4. Lists the claims per token kind (ID, access, app-only, API, userinfo) with their source. A claim that changes `sub` comes with the reverse lookup that userinfo, introspection and logout need.
5. Says whether access tokens stay JWTs. Opaque tokens use the access-token hook and the opaque-token cache (cleared by `/test/reset`).
6. Names its faults. They are accepted only with that profile chosen; loading fails naming the fault and the profile it needs.
7. States the provider's grants, discovery members and DPoP support in `TestProfileGrantMatrix`.
8. Maps the provider's client libraries to settings in [Emulation profiles](profiles.md), and runs one of them against IdPify as the independent check.
9. Keeps every shared emulation-profiles scenario passing, and adds the provider to the overview and startup-log tests.

## Tests

```sh
go vet ./... && go test ./...
go test -race -count=1 ./...
gofmt -l .                    # must print nothing
sh tools/spectrace.sh --main  # every spec scenario has a test; must print nothing
sh tools/crosscheck/run.sh    # optional: needs python3 with lxml, cryptography, opencv-python
sh tools/examples.sh          # runs the examples; skips those whose tools (Docker, Go, ...) are missing
```

With `make`, `make check` runs gofmt, vet, the race tests, the release tool's tests, the spec trace and the OpenSpec validation in one go; `make crosscheck` and `make examples` run the last two lines.

The tests include RFC and independently generated vectors (TOTP, JWTs, DPoP proofs, SAML signatures and `EncryptedID`s), WebAuthn with a software authenticator, and end-to-end flows over HTTP for every protocol, fault and profile, including the negative cases. Hand-written crypto and formats are cross-checked against independent implementations, as described above.
