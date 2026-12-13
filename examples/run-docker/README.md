# Run the Docker image

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

Three ways to run the image `ghcr.io/mortenskou/idpify:1.1.0`:

1. With `config.json` mounted read-only, everything in memory. The port is published on `127.0.0.1` only, so nothing outside your machine reaches the test IdP.
2. With a named volume for `/idp/data`, so users, clients and the signing key survive a new container (`config-volume.json`).
3. Without a file: the configuration in the `IDPIFY_CONFIG` environment variable.

The image has no shell and no `curl`, so it cannot check its own health. Poll `/healthz` from outside instead.

## Run it

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password

# 1. A mounted file, in memory
docker run --rm -p 127.0.0.1:8080:8080 -e IDP_ADMIN_PASSWORD \
  -v "$PWD/config.json:/idp/config.json:ro" ghcr.io/mortenskou/idpify:1.1.0

# 2. State in a named volume
docker volume create idpify-data
docker run --rm -p 127.0.0.1:8080:8080 -e IDP_ADMIN_PASSWORD \
  -v "$PWD/config-volume.json:/idp/config.json:ro" -v idpify-data:/idp/data \
  ghcr.io/mortenskou/idpify:1.1.0

# 3. No file
docker run --rm -p 127.0.0.1:8080:8080 -e IDP_ADMIN_PASSWORD \
  -e IDPIFY_CONFIG="$(cat config.json)" ghcr.io/mortenskou/idpify:1.1.0
```

`${IDP_ADMIN_PASSWORD}` in the configuration is read from the container's environment, so pass the variable with `-e`. `sh run.sh` runs all three and checks them.

## What to expect

Each container answers `ok` at `http://localhost:8080/healthz`. With the named volume, the signing key's `kid` in `/jwks` is the same after the container is replaced; in memory it changes. The log line `idpify listening` names the source: `config=config.json` or `config=IDPIFY_CONFIG`. The script ends with `run-docker: ok`.
