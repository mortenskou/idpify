# GitLab CI

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

`.gitlab-ci.yml` has two jobs that run the same tests, `tests.sh`, in two ways:

- **`e2e-service`:** IdPify as a [service](https://docs.gitlab.com/ci/services/) with the alias `idp`. A service starts before the job's files are there, so it gets its whole configuration from `IDPIFY_CONFIG`, a YAML block scalar. The issuer is `http://idp:8080`, the name the job uses to reach it. The job polls `/healthz`, since the image has no health check of its own.
- **`e2e-binary`:** the release binary, checked against the release's `SHA256SUMS` before it runs, with `config.json` from the repository. Its log is printed when the job fails.

The admin password and the client secret are masked CI/CD variables, referenced as `${IDP_ADMIN_PASSWORD}` and `${IDP_CLIENT_SECRET}`. The job image is pinned by digest.

## Run it

Copy `.gitlab-ci.yml`, `config.json` and `tests.sh` into your project, and add the CI/CD variables `IDP_ADMIN_PASSWORD` and `IDP_CLIENT_SECRET` (Settings, CI/CD, Variables; masked). Replace `tests.sh` with your own tests; `IDP_URL` tells them where IdPify is.

To try `tests.sh` on your machine:

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
sh tests.sh
```

## What to expect

Both jobs pass, and `tests.sh` ends with `tests passed`: discovery names the issuer, and alice's user info comes back with her e-mail address. The masked values show as `[MASKED]` in the job log.

This repository checks the file's YAML, its embedded configuration and its pinned versions, but does not run it: there is no GitLab runner in its CI.
