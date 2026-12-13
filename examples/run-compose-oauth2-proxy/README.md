# Docker Compose with oauth2-proxy

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A real relying party in front of an app: [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) signs users in with IdPify and passes them on to a small upstream app ([whoami](https://github.com/traefik/whoami), which prints the request it gets).

- **One issuer name for the browser and the proxy.** The issuer is `http://idp.localtest.me:8080`. On your machine `idp.localtest.me` resolves to `127.0.0.1`, where the port is published; on the Compose network it is a network alias of the `idp` service. So the browser and oauth2-proxy reach IdPify under the same name, and the `iss` in tokens matches for both. The app is `http://app.localtest.me:4180` the same way.
- **Waiting for IdPify.** The image has no shell to run a health check, so `run.sh` polls `/healthz` from outside, and oauth2-proxy restarts until discovery answers.
- **A scripted sign-in** from a container on the Compose network (`signin.sh`): the app sends the browser to IdPify, the user signs in, and the app shows who it is.
- Third-party images are pinned by digest.

## Run it

```sh
docker compose --env-file example.env up -d
```

Open <http://app.localtest.me:4180> and sign in as `alice` with `alice-pass`. To run the scripted sign-in and stop everything afterwards:

```sh
sh run.sh
```

## What to expect

The browser lands on the whoami page, which shows `X-Forwarded-Email: alice@example.test` and `X-Forwarded-User`. `run.sh` checks the same from the `signin` container and ends with `run-compose-oauth2-proxy: ok`.

`OAUTH2_PROXY_COOKIE_SECRET` must be 16, 24 or 32 bytes; make your own with `openssl rand -base64 32 | tr -- '+/' '-_'`.
