# FAPI 2.0: a Message Signing client

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A [FAPI 2.0](../../docs/oidc.md#fapi-20) client, set to `"fapi": "2.0-message-signing"`, against IdPify over https. `client/main.go` is a small client in Go (standard library only) that:

- makes an ES256 key and publishes it at its `jwks_uri` (`http://127.0.0.1:3001/jwks`), where IdPify fetches it;
- pushes a signed request object to `/par` (`typ` `oauth-authz-req+jwt`, `aud` the issuer, `nbf` and `exp` ten minutes apart, PKCE with S256, `response_mode=jwt`), authenticating with a `private_key_jwt` assertion whose `aud` is the issuer;
- signs alice in as a browser would, with only `client_id` and `request_uri` in the authorization request;
- checks the signed (JARM) authorization response against IdPify's published keys: `iss`, `aud` and `state`;
- redeems the code with a DPoP proof and gets a DPoP-bound token (`cnf.jkt`), calls userinfo with it, and refreshes twice with the same refresh token, which FAPI 2.0 does not rotate.

Then it checks what must be refused: a token request without a DPoP proof (the code is still good afterwards), parameters pushed without a request object, and an assertion addressed to the PAR endpoint instead of the issuer.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password
idpify -config config.json &
go run client/main.go -issuer https://localhost:8443 -cacert data/tls_cert.pem
```

IdPify makes its certificate at the first start (`tls.self_signed`) and saves it in `data/`; the client trusts that file only. `sh run.sh` starts IdPify in a temporary folder, runs the client and stops IdPify.

## What to expect

Each step prints one line. The pushed request gets a `request_uri`; the callback holds only `response`, a JWT signed with ES256 whose `iss` is the issuer and whose `aud` is `bank`; the token response says `token_type` `DPoP` and has no new refresh token when refreshing. The token request without a proof gets 400 `invalid_request`, the unsigned push 400 `invalid_request_object` and the assertion for the endpoint 401 `invalid_client`. The script ends with `oidc-fapi2: ok`.
