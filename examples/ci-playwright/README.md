# Playwright: a browser test of the sign-in

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Browser tests with [Playwright](https://playwright.dev/) (`@playwright/test` 1.66.0, plain JavaScript modules) that sign in the three ways a user can:

- **a password:** alice fills in IdPify's sign-in form;
- **a second factor:** bob has MFA required and the fixed TOTP seed `JBSWY3DPEHPK3PXP`. The test computes the current code itself (RFC 6238, with `node:crypto`), so no authenticator app is needed;
- **a passkey:** Chrome's virtual authenticator, added over the Chrome DevTools Protocol (`WebAuthn.enable`, `WebAuthn.addVirtualAuthenticator`), creates a passkey on the account page and signs alice in with it. The whole WebAuthn ceremony runs headlessly against real browser code.

The tests sign in to IdPify's own account page. In your tests, start at your app and expect to land back there. CI only checks that the programs parse; it does not install or run Playwright.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify`) on `http://localhost:8080`, runs `npm ci` and `npx playwright install chromium` in this folder, and then `npx playwright test`. Passkeys need a secure context: `http://localhost` is one; for another host name use https (see [`run-https-self-signed`](../run-https-self-signed/)).

## What to expect

```
  ✓  1 [chromium] › tests/signin.spec.mjs › alice signs in with her password
  ✓  2 [chromium] › tests/signin.spec.mjs › bob signs in with his password and a TOTP code
  ✓  3 [chromium] › tests/signin.spec.mjs › alice adds a passkey and signs in with it
  3 passed
```

and `ci-playwright: ok`. A failed test leaves a trace in `test-results/`.
