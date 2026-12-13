# Tasks

## 1. Asset check

- [x] 1.1 Write `TestAssetsComplete` (Spec: release / Complete draft), `TestAssetsMissing` (Spec: release / Draft missing a file) and `TestAssetsExtra` (Spec: release / Draft with an extra file) in `tools/release`; see them fail because there is no `assets` command
- [x] 1.2 Add the `assets` command to `tools/release`

## 2. Workflow

- [x] 2.1 Write `TestReleaseDraftFirst` in `workflows_test.go`; see it fail on today's release step
- [x] 2.2 Change the release step of `.github/workflows/release.yml`: remove earlier drafts of the tag, create a draft, check its uploaded assets with `tools/release assets`, publish it

## 3. Docs

- [x] 3.1 Describe the draft and what a failed run leaves in the release steps of `CLAUDE.md`, and the command in the tool's package comment

## 4. Verification

- [x] 4.1 Run `make check` and `sh tools/spectrace.sh`
