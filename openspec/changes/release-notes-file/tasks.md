# Tasks

## 1. Notes command

- [x] 1.1 Write `TestNotesHandWritten` (Spec: release / Release with a notes file) and `TestNotesGenerated` (Spec: release / Release without a notes file) in `tools/release`; run them and see them fail because there is no `notes` command
- [x] 1.2 Add the `notes` command to `tools/release`: read `<dir>/<tag>.md` if present, write the text then the install block, print `generate=true|false`

## 2. Notes check

- [x] 2.1 Write `TestNotesFilesUnpublishable` (Spec: release / Notes file the workflow cannot publish) and `TestNotesFileRelativeLink` (Spec: release / Notes file with a relative link) with fixture directories; see them fail
- [x] 2.2 Add the check of a notes directory (file names, empty text, relative links) and a test that runs it on `.github/release-notes`

## 3. Workflow

- [x] 3.1 Write a test in `workflows_test.go` that the release step builds its notes with `tools/release notes` and passes `--generate-notes` only from its output; see it fail
- [x] 3.2 Change the release step in `.github/workflows/release.yml` to use the command

## 4. Notes and docs

- [x] 4.1 Write `.github/release-notes/v1.0.0.md` with the text the owner approved, links absolute
- [x] 4.2 Mention the notes file in the release steps of `CLAUDE.md` and the tool's package comment

## 5. Verification

- [x] 5.1 Run `go vet ./...`, `gofmt -l .`, `go test -race -count=1 ./...`, `go test -count=1 ./tools/release`, `sh tools/spectrace.sh` and `openspec validate --all --strict`
