# An app built for AD FS, against the AD FS profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

IdPify's [AD FS profile](../../docs/profiles.md#replacing-ad-fs) presents AD FS's OpenID Connect surface under `/adfs/`, so an app configured for `https://fs.contoso.com/adfs` needs only the host changed. `app.py` does over HTTP, with Python's standard library only, what an app's MSAL or OIDC library does, and checks the answers the app reads:

1. discovery, with AD FS's two issuers (`issuer` and `access_token_issuer`) and its trailing-slash endpoints;
2. the code flow: `upn`, `unique_name`, an access token for `urn:microsoft:userinfo` with the access token issuer and `group`, and userinfo answering `sub` only;
3. a multi-resource refresh: the same refresh token gets an access token for the API named in `resource`, which userinfo refuses (`MSIS9921`);
4. a wrong client secret (`MSIS9622`);
5. sign-out to the app's redirect URI, which AD FS accepts as the post-logout URI.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret IDP_API_SECRET=test-only-api-secret
idpify -config config.json &
python3 app.py
```

`sh run.sh` starts IdPify, runs `app.py` and stops it.

## What to expect

Each step prints what it checked, such as `access_token_issuer: http://localhost/adfs/services/trust` and `API access token aud: tasks-api`. The script ends with `emulate-adfs: ok`. For MSAL, Microsoft.Identity.Web and SAML library settings, see [Replacing AD FS](../../docs/profiles.md#replacing-ad-fs).
