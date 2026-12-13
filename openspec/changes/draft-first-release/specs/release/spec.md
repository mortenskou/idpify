# Spec Delta

## ADDED Requirements

### Requirement: Releases are published complete
The release workflow SHALL create the GitHub release as a draft carrying the release archives and `SHA256SUMS`, check that the draft holds exactly the files the release build produced, and only then publish it. A draft that lacks a built file or holds a file the build did not produce MUST NOT be published; the check SHALL fail naming each such file, and the release stays a draft.

#### Scenario: Complete draft
- **GIVEN** a release build that produced six archives and `SHA256SUMS`, and a draft holding exactly those seven files
- **WHEN** the draft is checked
- **THEN** the check passes and the release may be published

#### Scenario: Draft missing a file
- **GIVEN** a release build that produced six archives and `SHA256SUMS`, and a draft without `idpify_1.0.0_windows_arm64.zip`
- **WHEN** the draft is checked
- **THEN** the check fails naming `idpify_1.0.0_windows_arm64.zip`

#### Scenario: Draft with an extra file
- **GIVEN** a release build that produced six archives and `SHA256SUMS`, and a draft that also holds `notes.txt`
- **WHEN** the draft is checked
- **THEN** the check fails naming `notes.txt`
