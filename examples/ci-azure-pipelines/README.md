# Azure Pipelines with the Entra ID profile

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A pipeline for an app built for Microsoft Entra ID. `azure-pipelines.yml` runs IdPify as a [service container](https://learn.microsoft.com/azure/devops/pipelines/process/service-containers) with the [Entra ID profile](../../docs/profiles.md#replacing-entra-id): the tenant authority `http://localhost:8080/{tenant_id}`, its discovery document and `/oauth2/v2.0/token`, and tokens with `tid`, `oid` and app roles.

- The configuration is in `IDPIFY_CONFIG`, a YAML block scalar, so nothing has to be mounted.
- The secrets come from a variable group. Azure Pipelines passes secret variables to a container only when they are mapped in its `env`, as `$(IDP_CLIENT_SECRET)`; IdPify then reads them as `${IDP_CLIENT_SECRET}`.
- A step polls `/healthz`, since the image has no health check of its own.
- `tests.sh` checks the tenant's issuer, an app-only token for the `orders-api` API (`idtyp` `app`), and alice's `oid` and `roles`.

## Run it

In Azure DevOps, create the variable group `idp-test-secrets` (Pipelines, Library) with the secret variables `IDP_ADMIN_PASSWORD` and `IDP_CLIENT_SECRET`, and allow the pipeline to use it. Copy `azure-pipelines.yml` and `tests.sh` into your repository.

To try `tests.sh` on your machine with `config.json`, the same configuration as a file:

```sh
export IDP_ADMIN_PASSWORD=test-only-admin-password IDP_CLIENT_SECRET=test-only-client-secret
idpify -config config.json &
sh tests.sh
```

## What to expect

The pipeline passes and `tests.sh` prints the issuer `http://localhost:8080/6f1c2e4a-0b9d-4c3e-8a7f-123456789abc/v2.0`, the app-only token's `tid` and `"idtyp": "app"`, alice's `oid` and `"roles": ["Reader"]`, and `tests passed`.

This repository checks the file's YAML, its embedded configuration and its pinned versions, but does not run it: there is no Azure DevOps agent in its CI.
