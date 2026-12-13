# Proposal

## Why

The release workflow asks GitHub to generate the notes from the pull requests merged since the previous release. For the first release that list is one Dependabot bump, which reads as if 1.0.0 were a Node update. A release that deserves its own words (the first one, and later a new major version) needs hand-written notes, reviewed in a pull request before the tag is pushed.

## What Changes

- A release whose tag has a notes file in the repository gets that text, followed by the install instructions, instead of GitHub's generated list of pull requests. A release without one keeps today's notes: the install instructions and the generated list.
- The repository checks refuse a notes file that the release workflow could never publish (named after no publishable tag, or empty) and one with a relative link, which does not resolve on the release page.
- The first notes file, for `v1.0.0`, introduces IdPify as the first stable release.

Out of scope: changing the notes of a published release, notes for pre-releases beyond what the same file mechanism gives, and a changelog file.

No change to `config.json`, the stored JSON formats, endpoints, cookies or the binary; existing data keeps working.

Security-relevant surface: the release workflow (S10). The notes are read from the tagged commit, which the release workflow already requires to be on `main`; no new permission, input or action.

## Capabilities

### New Capabilities

### Modified Capabilities
- `release`: releases can carry hand-written notes from the repository instead of the generated list.

## Impact

- `tools/release`: a `notes` command that writes the release notes and says whether to ask GitHub for the generated list; a check of the notes files.
- `.github/workflows/release.yml`: the release step uses that command.
- `.github/release-notes/v1.0.0.md`: the notes of the first stable release.
- `CLAUDE.md`: the release steps mention the notes file.
