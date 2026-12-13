# Spec Delta

## ADDED Requirements

### Requirement: Hand-written release notes
A release whose tag has a notes file in the repository SHALL use that file's text as its notes, followed by the install instructions for that version, and SHALL NOT add GitHub's generated list of pull requests. A release without a notes file SHALL keep the install instructions followed by the generated list. The repository checks MUST refuse a notes file that is not named after a tag the release workflow publishes, that is empty, or that holds a relative link, and SHALL name the file.

#### Scenario: Release with a notes file
- **GIVEN** a notes file for `v1.0.0` with the text "IdPify 1.0.0 is the first stable release."
- **WHEN** the release notes for `v1.0.0` are built
- **THEN** they start with that text, carry `docker pull` and `go install` lines for version `1.0.0`, and the generated list is not asked for

#### Scenario: Release without a notes file
- **GIVEN** no notes file for `v1.0.1`
- **WHEN** the release notes for `v1.0.1` are built
- **THEN** they carry the `docker pull` and `go install` lines for version `1.0.1` and the generated list is asked for

#### Scenario: Notes file the workflow cannot publish
- **GIVEN** notes files named `v0.9.0.md`, `notes.md` and an empty `v1.2.0.md`
- **WHEN** the repository checks run
- **THEN** they fail and name each of the three files

#### Scenario: Notes file with a relative link
- **GIVEN** a notes file for `v1.1.0` linking `docs/versioning.md`
- **WHEN** the repository checks run
- **THEN** they fail and name the file and the link
