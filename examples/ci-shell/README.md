# A POSIX script for any CI

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

`with-idpify.sh` wraps your tests for any CI system that runs shell commands (Jenkins, Buildkite, Drone, a Makefile):

- it starts IdPify in the background with `config.json`;
- it waits for `/healthz`, but no longer than 30 seconds;
- it runs the test command you give it;
- it always stops IdPify, also when the tests fail or the job is cancelled;
- when something fails, it prints IdPify's log, so the job output shows why.

Its exit status is the test command's.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
sh with-idpify.sh sh tests.sh
```

`IDPIFY_BIN` names the binary (default `idpify` on the `PATH`) and `IDPIFY_CONFIG_FILE` the configuration (default `config.json` next to the script). `sh run.sh` runs it once with `tests.sh` and once with a test that fails.

## What to expect

With `tests.sh` the output ends with `tests passed` and the exit status is 0. With a failing test the exit status is that test's, and the output ends with IdPify's log after the line `--- IdPify log`. No `idpify` process is left running either way. The script ends with `ci-shell: ok`.
