# A tour of the admin UI

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

What you can do in the admin UI without editing a file, on a configuration with three users, two OIDC clients and a SAML app. The tour takes about ten minutes. Everything happens in memory, so a restart brings back the configuration as it is.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json
```

Open <http://localhost:8080/admin> and sign in as `admin` with that password. Then:

1. **Overview.** The counts, and every URL an app needs: discovery, issuer, token and userinfo endpoints, the SAML metadata and SSO URLs, and the signing certificate. Each has a copy button. The **Instance** card says that storage is in memory and that test mode shows TOTP codes.
2. **Users.** alice has no second factor. bob must use one and has TOTP set up from a fixed seed. carol must use one but has none yet. Open carol and note **Second factors**: empty. Open bob: **Reset two-step verification** removes his TOTP, so his next sign-in enrols a new one.
3. **Sign in as a user.** In a private window, open <http://localhost:8080/account> and sign in as carol with `carol-pass`. She must set up a second factor before she gets in: scan the QR code with an authenticator app, or add a passkey. With `test_mode.show_totp_codes` the MFA page shows bob's current code, so you can sign in as him without an app.
4. **OIDC clients.** `web` is a confidential client. **Try it** starts an authorization request to the client's first redirect URI, as the app would. `web-expired` is the same app with the fault **Expired tokens**: every token it gets expired an hour ago. Change the fault on the form to see how your app reacts to each one, and **Save client**. **Rotate secret** makes a new client secret.
5. **SAML providers.** "Example SAML app" with a persistent NameID. A new provider can be added by pasting its metadata XML.
6. **Sessions.** Your own session and carol's, with the apps each used. **Revoke** ends one; apps with a back-channel logout URI are told.
7. **Signing keys** (on the overview). **Rotate key** publishes a new signing key next to the old one, as a real provider does now and then. **Retire previous key** stops publishing the old one: an app that cached it should fetch the key set again.

## What to expect

carol's first sign-in goes through the forced enrolment page, then her account page. bob's sign-in asks for a code, shown on the page. A client saved with a fault keeps it until you clear it, or until IdPify restarts and applies `config.json` again. After **Rotate key** the overview shows a current and a previous key ID, and `/jwks` lists both.
