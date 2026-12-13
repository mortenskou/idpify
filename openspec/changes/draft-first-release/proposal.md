# Proposal

## Why

The repository has immutable releases on: once a release is published, its files and tag cannot change, and a deleted release's tag name can never be used again. The release workflow creates and publishes the release in one `gh release create` call, so nothing checks that every file arrived before the release becomes immutable. A release missing an archive would have to be replaced by a new version.

## What Changes

- The release workflow creates the GitHub release as a draft with the archives and `SHA256SUMS`, checks that the draft holds exactly the files the build produced, and only then publishes it. A draft that fails the check stays a draft and the run fails.
- Drafts left for the same tag by an earlier failed run are removed before the new draft is created, so a retried run checks and publishes the right one. Drafts are not immutable and were never public.
- The release tool gets the comparison of the built files with the draft's files, so it is tested in Go.

Out of scope: signing or attesting the archives, and changing what the release contains.

No change to `config.json`, the stored JSON formats, endpoints, cookies or the binary.

Security-relevant surface: the release workflow (S10). No new permission: the release job already has `contents: write`; no new action.

## Capabilities

### New Capabilities

### Modified Capabilities
- `release`: a release is published only after its draft holds exactly the built files.

## Impact

- `tools/release`: an `assets` command that compares the built files with a list of the draft's files.
- `.github/workflows/release.yml`: the release step creates a draft, checks it, then publishes it.
- `CLAUDE.md`: the release steps describe the draft and what a failed run leaves.
