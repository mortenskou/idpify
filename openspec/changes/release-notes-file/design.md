# Design

## Context

The release step of `.github/workflows/release.yml` writes an install block to a file and calls `gh release create ... --generate-notes --notes-file <file>`, so GitHub puts the generated list of merged pull requests after the install block. The release tool (`tools/release`) already holds the release logic that has Go tests (`build`, `meta`), and the workflow only calls it.

## Decisions

- **Notes files live in `.github/release-notes/<tag>.md`.** One file per tag, reviewed in a pull request like any change, and read from the tagged commit, so what is published is what was merged. Not under `docs/`: those pages are packed into the archives and published on the website, and release notes are neither.
- **The release tool builds the notes.** A new command, `release notes -tag <tag> -image <image> -repo <owner/name> -dir .github/release-notes -out <file>`, writes the notes and prints `generate=true` or `generate=false`. The workflow adds `--generate-notes` only for `generate=true`. Keeping the logic in Go puts it under the tool's tests instead of in shell inside YAML.
- **Order: the hand-written text first, then the install block.** The text introduces the release; the install block is the same for every release. Without a file the order stays as today (install block, then the generated list).
- **The check runs with the repository tests.** `tools/release` exports nothing, so the check is a function in the tool, tested with fixtures in the tool's tests, and run on the real directory by a test in the same package (`go test ./tools/release`, which CI and `make check` already run). A file name must be `v<tag>.md` for a tag the release workflow publishes (the same `publishable` rule as `meta`); the text must not be empty after trimming; a Markdown link or image whose target has no scheme (`](docs/x.md)`, `](#anchor)`) is relative and refused, because the release page resolves it against the release URL, not the repository.

## Test strategy

All unit tests in `tools/release` (the tool's package), each tied to its scenario:

- Release with a notes file: `notes` with a fixture file returns the text first, the install lines for `1.0.0`, and `generate=false`. First failing test: `TestNotesHandWritten` (the command does not exist yet).
- Release without a notes file: an empty fixture directory gives the install lines for `1.0.1` and `generate=true`.
- Notes file the workflow cannot publish: a fixture directory with `v0.9.0.md`, `notes.md` and an empty `v1.2.0.md` gives three problems naming each.
- Notes file with a relative link: a fixture with `[x](docs/versioning.md)` gives a problem naming the file and the link; absolute `https://` links pass.
- The real `.github/release-notes` passes the check.
- The workflow's release step calls `tools/release notes` and passes `--generate-notes` only through its output: checked by reading the step from `release.yml` in `workflows_test.go`, as `TestImageSteps` does for CI.
