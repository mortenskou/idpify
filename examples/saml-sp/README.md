# A SAML service provider

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

What a SAML service provider (SP) sees of IdPify, with `curl` and `openssl` playing the SP and the browser:

1. **The IdP metadata** at `/saml/metadata`: the entity ID (the issuer), the SSO URL and the signing certificate. Give your SP this URL.
2. **Registering the SP:** `service_providers` in `config.json`, with its entity ID, ACS URL, the `persistent` NameID format (alice's fixed `id` becomes her NameID), its signing certificate, and `require_signed_requests`. The certificate comes from `SP_CERTIFICATE`, because `run.sh` makes the SP's key when it runs. You can also paste the SP's metadata XML into the admin UI.
3. **IdP-initiated SSO:** `/saml/idp-init?sp=<entity ID>` answers with a form that posts the `SAMLResponse` to the SP's ACS. `run.sh` decodes it and reads the status, issuer, NameID and audience: the values your SP must check, along with the signature.
4. **SP-initiated SSO with the HTTP-Redirect binding:** an `AuthnRequest`, raw-DEFLATE compressed, base64 and URL-encoded, signed with the SP's key over `SAMLRequest`, `RelayState` and `SigAlg` (RSA-SHA256). The response's `InResponseTo` names the request. The same request without a signature is refused.

## Run it

```sh
sh run.sh
```

It makes the SP's key in a temporary folder, starts IdPify with `SP_CERTIFICATE` set, and runs each step. To run IdPify on its own for your SP, set `SP_CERTIFICATE` to your SP's certificate (PEM) first:

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password SP_CERTIFICATE="$(cat sp.crt)"
idpify -config config.json
```

## What to expect

The response has the status `urn:oasis:names:tc:SAML:2.0:status:Success`, the issuer `http://localhost:8080`, the NameID `alice-1` and the audience `http://localhost:4000/saml/metadata`, and its assertion is signed. The SP-initiated response's `InResponseTo` is the request's `ID`. The unsigned request gets 400. The script ends with `saml-sp: ok`.

The SAML faults (`expired`, `wrong_audience`, `wrong_issuer`, `bad_signature`, `unsigned`) are set per SP with `fault`, to check that your SP refuses each: see [Security testing in CI](../../README.md#security-testing-in-ci).
