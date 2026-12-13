# Design

## Context

With immutable releases, GitHub recommends creating a release as a draft, attaching every asset, and then publishing it. The release step today runs one `gh release create <tag> dist/* ...`; whether `gh` uses a draft internally is not documented, and nothing checks the files.

## Decisions

- **Draft, check, publish in the one release step.** `gh release create ... --draft` uploads the files to a draft. The step then reads the draft's uploaded assets through the REST API, compares them with `dist/` using the release tool, and publishes with `PATCH /releases/{id}` (`draft=false`, `make_latest` from `meta`'s `latest`). The prerelease flag is set when the draft is created.
- **The draft is found by tag through the API, never by `gh release view <tag>`.** Before creating it, the step deletes drafts with the same tag left by a failed run (drafts are not immutable and were never published). After creating it, the step requires exactly one draft with that tag and uses its ID for the check and the publish, so a retried run cannot publish another run's draft.
- **The comparison is a release tool command.** `release assets -dir dist -names <file>` lists the regular files in `dist/` and the names in the file, and reports each name only on one side. It exits non-zero on any difference. Go tests cover it; the workflow only wires it.
- **Assets count only when uploaded.** The list of the draft's assets keeps only those with `state` `uploaded`, so a half-finished upload counts as missing.

## Test strategy

- Complete draft, Draft missing a file, Draft with an extra file: unit tests in `tools/release` on fixture `dist` directories and name lists, through the `assets` command (exit status and output naming the file). First failing test: `TestAssetsComplete` (no `assets` command yet).
- The workflow wiring: `TestReleaseDraftFirst` in `workflows_test.go` reads the release step and checks, in order, the removal of earlier drafts, `gh release create` with `--draft` and without `--latest`, the `assets` check on uploaded assets, and the publish with `draft=false`; and that no `gh release create` line publishes directly.
