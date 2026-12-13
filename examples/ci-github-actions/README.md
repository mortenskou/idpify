# GitHub Actions

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

`.github/workflows/idp-tests.yml` has two jobs that do the same tests, `tests.sh`, in two ways:

- **`service`:** IdPify as a service container. A service starts before the checkout, so it cannot mount a file from the repository: its whole configuration is in `IDPIFY_CONFIG`, as a YAML block scalar. The secrets are repository secrets passed as their own variables and referenced as `${IDP_CLIENT_SECRET}`, so GitHub masks them in the log. A step polls `/healthz`, as the image has no health check of its own.
- **`binary`:** the release binary, downloaded and checked against `SHA256SUMS` before it runs, with `config.json` from the repository. The log is printed when a step fails.

Only GitHub's own actions are used, pinned to a full commit hash, and the workflow token can only read.

## Run it

Copy `.github/workflows/idp-tests.yml`, `config.json` and `tests.sh` into your repository, and add the repository secrets `IDP_ADMIN_PASSWORD` and `IDP_CLIENT_SECRET` (Settings, Secrets and variables, Actions). Replace `tests.sh` with your own tests.

`sh run.sh` runs the same steps on your machine: IdPify with the configuration in `IDPIFY_CONFIG`, then `tests.sh`.

## What to expect

Both jobs pass. `tests.sh` prints the issuer and `tests passed`. In the job log the secrets show as `***`. `run.sh` ends with `ci-github-actions: ok`.
