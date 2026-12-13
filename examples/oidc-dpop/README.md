# DPoP: tokens bound to a key

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

[DPoP](../../docs/oidc.md#dpop) binds an access token to a key the client holds, so a stolen token is useless without the key. `client/main.go` is a small client in Go (standard library only) that:

- makes an ES256 key and its RFC 7638 thumbprint;
- sends a DPoP proof (a JWT signed with the key, with the key in its header) with the token request, and gets a token with `token_type` `DPoP` and `cnf.jkt` set to the thumbprint;
- calls `/userinfo` with `Authorization: DPoP <token>` and a new proof for that request, with `ath`, the token's hash.

Then it checks what must be refused: the same proof sent again, a proof for another URL, the bound token sent as `Bearer`, and a proof signed by another key. The client `app` has `dpop_bound_access_tokens`, so a token request without a proof is refused too.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
go run client/main.go -issuer http://localhost:8080 -client app
```

`sh run.sh` starts IdPify, runs the client and the request without a proof, and stops IdPify.

## What to expect

The token response says `token_type` `DPoP`, and `cnf.jkt` is the key's thumbprint. Userinfo answers 200 with alice's claims. The replayed proof, the proof for another URL and the proof by another key get 401 with `WWW-Authenticate: DPoP error="invalid_dpop_proof"` and a description naming the rule; the token sent as `Bearer` gets 401 `invalid_token`. The token request without a proof gets 400 `invalid_dpop_proof`. The script ends with `oidc-dpop: ok`.
