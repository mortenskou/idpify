# An app built for Azure AD B2C, against the B2C profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify's [B2C profile](../../docs/profiles.md#replacing-azure-ad-b2c) presents an Azure AD B2C tenant with its user flows, so an app configured for `https://contosob2c.b2clogin.com/contosob2c.onmicrosoft.com/B2C_1_signupsignin1` needs only the host changed. `app.py` does over HTTP, with Python's standard library only, what an app's MSAL or OIDC library does, and checks the answers the app reads:

1. the policy's discovery, with B2C's issuer (trailing slash included);
2. the code flow through the user flow: `tfp`, `ver` `1.0`, `emails`, the name parts, `sub` equal to `oid`, and B2C's token response members;
3. an API scope in B2C's form (`https://contosob2c.onmicrosoft.com/tasks-api/tasks.read`), with the policy in `p` as MSAL sends it;
4. a refresh at the policy, and the refusal at another policy (`AADB2C90088`);
5. a grant B2C does not offer (`AADB2C90086`);
6. sign-out at the policy's logout path.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret IDP_API_SECRET=test-only-api-secret
idpify -config config.json &
python3 app.py
```

`sh run.sh` starts IdPify, runs `app.py` and stops it.

## What to expect

Each step prints what it checked, such as `tfp: B2C_1_signupsignin1` and `at another policy: (400, 'invalid_grant', 'AADB2C90088: ')`. The script ends with `emulate-b2c: ok`. For MSAL.js and Microsoft.Identity.Web settings, see [Replacing Azure AD B2C](../../docs/profiles.md#replacing-azure-ad-b2c).
