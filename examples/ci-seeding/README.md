# Reproducible seeding

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A pipeline that sets IdPify up from the configuration alone and gets the same result on every run:

- `in_memory`: every start begins from the file;
- a fixed `id` per user, so `sub` (and the SAML NameID) never changes;
- the signing key and certificate from the pipeline's secrets (`signing.key`, `signing.certificate`), so the key ID and the certificate never change and an app can pin them;
- a fixed `totp_secret`, so tests compute second-factor codes themselves;
- a disabled user, for a test of a refused sign-in;
- every secret as `${NAME}`.

## Run it

Make the signing key once and store both files with the pipeline's secrets, never in the repository:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=idpify" \
  -keyout signing.key -out signing.crt
export IDP_SIGNING_KEY=$PWD/signing.key IDP_SIGNING_CERT=$PWD/signing.crt
```

`sh run.sh` makes a key in a temporary folder, starts IdPify twice and compares the results.

## What to expect

Both runs give alice's ID token `"sub": "alice-1"`, and `/jwks` has the same `kid` and `/saml/metadata` the same certificate. carol, who is disabled, gets `invalid_grant`. The script ends with `ci-seeding: ok`.
