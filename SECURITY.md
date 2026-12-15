# Security policy

IdPify is an identity provider for testing, CI and development. It is not for production: never expose it to the internet and never give it real accounts or real secrets.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability reporting: [Report a vulnerability](https://github.com/mortenskou/idpify/security/advisories/new). Don't open a public issue.

Please include:

- the IdPify version (`idpify -version`) and the relevant part of your `config.json`, without secrets;
- the steps or the request that shows the problem;
- what you expected and what happened.

This is a spare-time project, so answers are best effort. Fixes go into the latest release only.

## In scope

Real bugs in the server itself, for example:

- a way around a signature, certificate or XML parsing check (signature wrapping, XXE, DTDs);
- CSRF, open redirects, cross-site scripting or path traversal;
- a test switch (test API, password grant, `magic_otp`, fault injection) that works while it is turned off;
- secrets or tokens leaking into logs, error messages or responses where they don't belong.

## Out of scope (by design)

These are features for testing, not vulnerabilities:

- the test API and the test-mode password grant issuing tokens without a sign-in page, once they are configured;
- fault injection producing expired, unsigned or otherwise broken tokens and responses;
- `test_mode.magic_otp` and `test_mode.show_totp_codes`;
- the self-signed TLS certificate and the example passwords in `config.example.json`;
- no rate limiting unless configured for a test, and no account lockout;
- problems that need an IdPify reachable from the internet or holding real accounts.
