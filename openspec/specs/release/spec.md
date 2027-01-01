# release Specification

## Purpose
How IdPify is distributed and released: the module, the version a binary reports, the repository's release files and documentation checks, the release pipeline, the versioning policy and the usage examples.

## Requirements

### Requirement: Installable by its public module path
The module SHALL be named `github.com/mortenskou/idpify`, so that `go install github.com/mortenskou/idpify@<version>` builds a binary named `idpify`. All packages of the project MUST be importable under that path and no package MUST still use the old bare `idpify` path.

#### Scenario: Module path
- **GIVEN** the repository
- **WHEN** the module's path is read and the program is built by its full path
- **THEN** the path is `github.com/mortenskou/idpify` and the build produces a binary named `idpify`

#### Scenario: Old import path
- **GIVEN** the repository's Go source files
- **WHEN** their imports are listed
- **THEN** none imports a path starting with `idpify/`

### Requirement: Version of an installed binary
A binary built without an injected version SHALL report the module version Go recorded at build time, without the leading `v`. An injected version MUST take precedence. When neither is present, or the recorded version is a development placeholder, the binary MUST report `dev`.

#### Scenario: Installed from a tag
- **GIVEN** a build with no injected version and recorded module version `v1.2.0`
- **WHEN** the binary is run with `-version`
- **THEN** it prints `idpify 1.2.0`

#### Scenario: Injected version wins
- **GIVEN** a build with injected version `1.3.0` and recorded module version `v1.2.0`
- **WHEN** the binary is run with `-version`
- **THEN** it prints `idpify 1.3.0`

#### Scenario: No version information
- **GIVEN** a build with no injected version and a recorded module version that is empty or `(devel)`
- **WHEN** the binary is run with `-version`
- **THEN** it prints `idpify dev`

### Requirement: No third-party modules
The module SHALL require no other module. The test suite MUST fail when the module definition requires a module, naming each one.

#### Scenario: Standard library only
- **GIVEN** the repository's module definition
- **WHEN** the dependency check runs
- **THEN** it reports no required modules

#### Scenario: Required module reported
- **GIVEN** a module definition that requires `example.com/x v1.0.0` in a single line and `example.com/y v0.2.0` in a block
- **WHEN** the dependency check runs on it
- **THEN** it fails naming `example.com/x` and `example.com/y`

### Requirement: License, security policy and production warning
The repository SHALL contain the MIT license naming the copyright holder and year, a security policy that directs reports to private vulnerability reporting and separates in-scope bugs from behaviour that is by design, and a README that warns before anything else that idpify is not for production. A check MUST fail naming each missing item.

#### Scenario: Release files present
- **GIVEN** the repository
- **WHEN** the release-readiness check runs
- **THEN** the license is the MIT text with `Copyright (c) 2026 Morten Skou`, the security policy links to private vulnerability reporting and has an out-of-scope section, and the README's first section after the title is the not-for-production warning

#### Scenario: Missing items reported
- **GIVEN** a copy of the repository without the security policy, with a license that is not MIT, and with the README warning moved below the installation section
- **WHEN** the release-readiness check runs on it
- **THEN** it fails naming the security policy, the license and the README warning

### Requirement: Documentation links resolve
Every relative link in the README, the pages under `docs/`, the examples' READMEs and the security policy SHALL name a file or folder that exists, and every `#anchor` into a Markdown file MUST name a heading of that file, by GitHub's anchor rules. Links inside code are not links. A check MUST fail naming the file, the link and what is missing.

#### Scenario: Links resolve (distribution)
- **GIVEN** the repository
- **WHEN** the documentation link check runs
- **THEN** it reports nothing

#### Scenario: Broken link or anchor
- **GIVEN** a page linking a missing file, and a page linking `#no-such-heading` of a file without that heading, and a link to a missing file inside a code block
- **WHEN** the documentation link check runs on them
- **THEN** it fails naming both broken links, and not the one in the code block

### Requirement: Archives carry the documentation
Every release archive SHALL hold the pages under `docs/` and the test API's OpenAPI description in a `docs` folder next to `README.md`, and `CHANGELOG.md` next to `README.md`, so that the README's links to them work in an unpacked archive. A build from a source tree without documentation pages MUST fail before any archive is written.

#### Scenario: Documentation packed
- **GIVEN** the tag `v1.2.3` and the repository
- **WHEN** a release build runs
- **THEN** each archive holds every `docs/*.md` page and `docs/test-api.openapi.json` under `docs/` and `CHANGELOG.md`, and every `docs/` link in the packed README names a packed page

#### Scenario: Documentation missing
- **GIVEN** a source tree without a `docs` folder
- **WHEN** a release build runs
- **THEN** it fails naming `docs` and the output directory holds no archive

### Requirement: Release archives from a tag
A release build for a tag `vMAJOR.MINOR.PATCH` with an optional `-PRERELEASE` suffix SHALL produce, for linux, darwin and windows on amd64 and arm64, a static binary with the version (tag without `v`) built in, packed with the license, README and example config in a `.tar.gz` (`.zip` for windows), plus a SHA-256 checksum file. Any other tag MUST be refused before anything is written.

#### Scenario: Archives built
- **GIVEN** the tag `v1.2.3`
- **WHEN** a release build runs into an empty directory
- **THEN** it holds `idpify_1.2.3_<os>_<arch>` archives for the six platforms (`.zip` for windows), each with the binary, `LICENSE`, `README.md` and `config.example.json`, and the host platform's binary prints `idpify 1.2.3`

#### Scenario: Checksums
- **GIVEN** a finished release build
- **WHEN** the SHA-256 of each archive is computed independently
- **THEN** the checksum file lists every archive exactly once, in `<hex>  <name>` lines, with matching values

#### Scenario: Rebuilt archives are identical
- **GIVEN** the same source, tag and source date
- **WHEN** the release build runs twice into two directories
- **THEN** the two checksum files are byte-for-byte equal

#### Scenario: Invalid tag
- **WHEN** a release build is asked for `1.2.3`, `v1.2`, `v1.2.3+build.5`, `v01.2.3`, `latest` or `v1.2.3; rm -rf /`
- **THEN** it fails naming the expected tag format and the output directory is not created

#### Scenario: Output directory not empty
- **GIVEN** an output directory that already contains a file
- **WHEN** a release build runs into it
- **THEN** it fails and the existing file is unchanged

### Requirement: Image tags and pre-releases
For a release tag the build SHALL give the container image tags `MAJOR.MINOR.PATCH`, `MAJOR.MINOR` and `latest`, and mark the GitHub release as latest, only when the version is not a pre-release and is the highest released version. A pre-release MUST get only its full version as image tag and MUST be marked as a pre-release. An invalid tag MUST yield no tags.

#### Scenario: Stable release
- **GIVEN** existing tags `v1.1.0` and `v1.2.0-rc.1`
- **WHEN** the image tags are computed for `v1.2.0`
- **THEN** they are `1.2.0`, `1.2` and `latest`, the release is not a pre-release and is marked latest

#### Scenario: Pre-release
- **GIVEN** existing tag `v1.1.0`
- **WHEN** the image tags are computed for `v1.2.0-rc.1`
- **THEN** the only tag is `1.2.0-rc.1`, the release is a pre-release and is not marked latest

#### Scenario: Patch to an older line
- **GIVEN** existing tags `v1.1.4` and `v1.2.0`
- **WHEN** the image tags are computed for `v1.1.5`
- **THEN** they are `1.1.5` and `1.1`, without `latest`, and the release is not marked latest

#### Scenario: Invalid tag for image
- **WHEN** the image tags are computed for `v1.2`
- **THEN** it fails naming the expected tag format and prints no tags

### Requirement: Released binaries report their version
A binary from a release build SHALL print `idpify <version>` for `-version` and SHALL name the same version in the log line it writes when it starts listening. A binary built without a version MUST say `dev` in both places, so an unstamped build is recognisable.

#### Scenario: Version in the startup log
- **GIVEN** a binary built with version `1.2.3`
- **WHEN** the server starts
- **THEN** the "listening" log line has `version=1.2.3`

#### Scenario: Unstamped build
- **GIVEN** a binary built without a version
- **WHEN** the server starts
- **THEN** the "listening" log line has `version=dev`

### Requirement: Automation is pinned and least-privileged
The repository's workflows SHALL use only GitHub-owned actions or the repository's own workflows, each external action pinned to a full commit hash. Every workflow MUST default to read-only repository access; only the jobs that publish the image or the release MAY get write access, and those jobs MUST run only after the complete CI workflow has passed.

#### Scenario: Workflows conform
- **GIVEN** the repository's workflow files
- **WHEN** the workflow check runs
- **THEN** it reports no problems, and the release workflow's image and release jobs both depend on a job that runs the CI workflow

#### Scenario: Unpinned or third-party action
- **GIVEN** a workflow that uses `actions/checkout@v5` and `docker/login-action@` followed by a full commit hash
- **WHEN** the workflow check runs on it
- **THEN** it fails naming both lines

#### Scenario: Broad permissions
- **GIVEN** a workflow with `contents: write` at the top level, or a CI job with `packages: write`
- **WHEN** the workflow check runs on it
- **THEN** it fails naming the permission and where it was granted

#### Scenario: Publishing without checks
- **GIVEN** a release workflow whose image job does not depend on the job that runs the CI workflow
- **WHEN** the workflow check runs on it
- **THEN** it fails naming the image job

### Requirement: Release builds restore no cache
The release workflow MUST NOT restore a build or module cache: its `setup-go` steps SHALL set `cache: false`, so published binaries are built only from the tagged source and the Go toolchain.

#### Scenario: Release build with a cache
- **GIVEN** a release workflow whose `setup-go` step does not set `cache: false`
- **WHEN** the workflow check runs on it
- **THEN** it fails naming that step's line

### Requirement: Hand-written release notes
A release's notes SHALL be the text of its tag's notes file, else of its version's changelog section, followed by the install instructions for that version, without GitHub's generated list of pull requests; a release with neither SHALL have the install instructions and the generated list. The repository checks MUST refuse, naming the file, a notes file that is not named after a tag the release workflow publishes, is empty, or holds a relative link.

#### Scenario: Release with a notes file
- **GIVEN** a notes file for `v1.0.0` with the text "IdPify 1.0.0 is the first stable release."
- **WHEN** the release notes for `v1.0.0` are built
- **THEN** they start with that text, carry `docker pull` and `go install` lines for version `1.0.0`, and the generated list is not asked for

#### Scenario: Release from the changelog
- **GIVEN** no notes file for `v1.1.0` and a changelog whose `## [1.1.0] - 2026-12-14` section says "Outages."
- **WHEN** the release notes for `v1.1.0` are built
- **THEN** they start with "Outages.", have no `## [1.1.0]` heading, carry the install lines for `1.1.0`, and the generated list is not asked for

#### Scenario: Release without a notes file
- **GIVEN** no notes file and no changelog section for `v1.0.2-rc.1`
- **WHEN** the release notes for `v1.0.2-rc.1` are built
- **THEN** they carry the `docker pull` and `go install` lines for version `1.0.2-rc.1` and the generated list is asked for

#### Scenario: Notes file the workflow cannot publish
- **GIVEN** notes files named `v0.9.0.md`, `notes.md` and an empty `v1.2.0.md`
- **WHEN** the repository checks run
- **THEN** they fail and name each of the three files

#### Scenario: Notes file with a relative link
- **GIVEN** a notes file for `v1.1.0` linking `docs/versioning.md`
- **WHEN** the repository checks run
- **THEN** they fail and name the file and the link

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

### Requirement: Published releases start at 1.0.0
The release workflow SHALL publish only tags `vMAJOR.MINOR.PATCH`, with an optional pre-release suffix, whose major version is 1 or higher. A tag with major version 0 MUST be refused before any image or release is published, with a message that names the tag and the rule. Builds that publish nothing (local builds and the CI dry run) MAY use any tag the release build accepts, including major version 0.

#### Scenario: First release
- **GIVEN** no published tags
- **WHEN** the release workflow computes the release for `v1.0.0`
- **THEN** it succeeds with version `1.0.0`, not a pre-release

#### Scenario: Tag before 1.0.0
- **WHEN** the release workflow computes the release for `v0.9.0` or `v0.1.0-rc.1`
- **THEN** it fails with a message naming the tag and that releases start at 1.0.0, and writes no outputs

#### Scenario: Dry-run build before 1.0.0
- **WHEN** a release build is made with the tag `v0.0.0-ci.42`
- **THEN** it builds the archives as for any valid tag

### Requirement: Pre-release names
A published pre-release SHALL have the suffix `-alpha.N`, `-beta.N` or `-rc.N`, where `N` is a whole number from 1 without leading zeros. Any other suffix MUST be refused by the release workflow before anything is published, with a message that names the tag and gives the allowed forms.

#### Scenario: Release candidate
- **WHEN** the release workflow computes the release for `v1.0.0-rc.1`
- **THEN** it succeeds with version `1.0.0-rc.1`, a pre-release, not marked latest

#### Scenario: Alpha and beta
- **WHEN** the release workflow computes the release for `v1.1.0-alpha.2` or `v1.1.0-beta.10`
- **THEN** it succeeds and marks the release as a pre-release

#### Scenario: Other pre-release forms
- **WHEN** the release workflow computes the release for `v1.0.0-rc1`, `v1.0.0-rc.0`, `v1.0.0-rc.01`, `v1.0.0-RC.1`, `v1.0.0-rc.1.2` or `v1.0.0-nightly`
- **THEN** it fails with a message naming the tag and the forms `-alpha.N`, `-beta.N` and `-rc.N`, and writes no outputs

### Requirement: What a version number promises
From 1.0.0, a release SHALL raise the major version when it has a breaking change, the minor version when it adds something, and only the patch version when it only fixes. A breaking change is one that can make a working setup, app or test fail after the upgrade with no change on the user's side. A setting MUST stay accepted for at least the rest of its major version once it is deprecated. This promise SHALL be stated on the versioning page, with the kinds of change on each side.

#### Scenario: Kinds of breaking change listed
- **GIVEN** the versioning page
- **WHEN** the documentation checks run
- **THEN** the page names as breaking: configuration keys, their meaning and defaults; command-line flags and environment variables; endpoint paths, parameters and the shape of their answers; the test API; fault, profile and other configured names; the image name, image tags and archive names; stored data and sessions files that no longer load

#### Scenario: Kinds of non-breaking change listed
- **GIVEN** the versioning page
- **WHEN** the documentation checks run
- **THEN** the page names as not breaking: additions that keep today's behaviour by default, clearer messages, fixes towards a standard or the emulated provider, and security fixes, and says the release notes call out such a fix when tests may notice it

#### Scenario: Deprecation rule missing
- **GIVEN** a copy of the versioning page without the deprecation rule
- **WHEN** the documentation checks run on it
- **THEN** they fail and name the missing deprecation statement

### Requirement: The versioning policy is documented
The user documentation SHALL have a versioning page, linked from the README, that states the rules of this capability: semantic versioning from 1.0.0, the version number's promise, the pre-release forms, and that a published tag is never moved or re-pushed (a mistake gets a new patch version). The repository's test suite MUST fail when the page, its README link or one of these statements is missing, naming what is missing.

#### Scenario: Policy page complete
- **GIVEN** the repository as released
- **WHEN** the documentation checks run
- **THEN** they find the versioning page, a link to it from the README, and each statement

#### Scenario: Statement missing
- **GIVEN** a copy of the versioning page without the statement that published tags are never moved
- **WHEN** the documentation checks run on it
- **THEN** they fail and name the missing statement

#### Scenario: Page not linked
- **GIVEN** a README without a link to the versioning page
- **WHEN** the documentation checks run on it
- **THEN** they fail and say the README does not link the page

### Requirement: Each example documents how to run it
The repository SHALL hold an examples folder with one directory per example and an index. Each example MUST have a description with the parts "What it shows", "Run it" and "What to expect", and the index MUST link every example directory and no other. The repository checks MUST fail, naming the example, when any of this is missing, and MUST fail when the folder or one of the required examples is absent.

#### Scenario: Documented examples pass
- **GIVEN** the examples folder with every required example, each described with the three parts, and an index linking each of them
- **WHEN** the repository checks run
- **THEN** the documentation check passes

#### Scenario: Example without run instructions
- **GIVEN** an example whose description has no "Run it" part
- **WHEN** the repository checks run
- **THEN** the check fails and names that example and the missing part

#### Scenario: Index out of step
- **GIVEN** an example directory that the index does not link, and an index link to a directory that does not exist
- **WHEN** the repository checks run
- **THEN** the check fails and names both

#### Scenario: Examples folder missing
- **GIVEN** no examples folder, or one without a required example
- **WHEN** the repository checks run
- **THEN** the check fails instead of passing with nothing checked

### Requirement: Example configurations load
Every example configuration, including one embedded in a CI file as the configuration variable, SHALL load with the server's own configuration loader, with the example's test values for its environment variables. The repository checks MUST fail, naming the file and the cause, when a configuration is refused or uses a variable without a default that the example's test values do not define.

#### Scenario: Configurations load
- **GIVEN** every example configuration and its example's test values
- **WHEN** the repository checks load them
- **THEN** each loads without error and its variables are replaced by the test values

#### Scenario: Unknown setting
- **GIVEN** an example configuration with a setting the server does not know
- **WHEN** the repository checks load it
- **THEN** the check fails and names the file and the setting

#### Scenario: Configuration embedded in a CI file
- **GIVEN** an example CI file whose IdPify service gets its configuration as an `IDPIFY_CONFIG` block with an unknown setting
- **WHEN** the repository checks load it
- **THEN** the check fails and names the CI file and the setting

#### Scenario: Undefined variable
- **GIVEN** an example configuration with `${IDP_CLIENT_SECRET}` and test values that do not define it
- **WHEN** the repository checks load it
- **THEN** the check fails and names the file and `IDP_CLIENT_SECRET`

### Requirement: Example scripts are checked
Every shell script in the examples SHALL be a POSIX shell script that stops on the first error and on an unset variable, and MUST parse without running. The repository checks MUST fail, naming the file, for a script that does not parse or lacks these settings.

#### Scenario: Scripts parse
- **GIVEN** the example shell scripts
- **WHEN** the repository checks parse each without running it
- **THEN** every script parses and declares that it stops on errors and unset variables

#### Scenario: Syntax error
- **GIVEN** an example script with an unclosed `if`
- **WHEN** the repository checks parse it
- **THEN** the check fails and names the file and the shell's message

### Requirement: Runnable examples run against this build
A runnable example (shell, curl, jq, Docker or standard-library Go) SHALL start IdPify from the binary or image built from the same commit, check its expected outcome and exit with failure when it does not occur. The example runner MUST run every runnable example one at a time and fail, naming the example, when one fails; it MUST skip an example whose tools are missing and, in strict mode as in CI, fail on a skip.

#### Scenario: All runnable examples pass
- **GIVEN** runnable examples whose expected outcomes occur
- **WHEN** the example runner runs in strict mode
- **THEN** it reports each as passed and exits with success

#### Scenario: Expected outcome does not occur
- **GIVEN** a runnable example whose check fails
- **WHEN** the example runner runs
- **THEN** it reports that example as failed, still runs the others, and exits with failure

#### Scenario: Missing tool
- **GIVEN** a runnable example that requires a tool not installed
- **WHEN** the example runner runs without strict mode, and again in strict mode
- **THEN** the first run reports it as skipped and exits with success, and the strict run exits with failure naming the tool

### Requirement: Library examples are syntax-checked, not run
An example whose point is a client library or browser automation SHALL be marked as syntax-only. The example runner MUST parse its Python and JavaScript programs without installing packages or running them, and MUST fail, naming the file, when one does not parse.

#### Scenario: Syntax-only example parsed
- **GIVEN** a syntax-only example with a valid Python program, a valid JavaScript module and a run script that would fail if it ran
- **WHEN** the example runner runs in strict mode
- **THEN** it reports the example as checked, does not run its script, and exits with success

#### Scenario: Syntax error in a library example
- **GIVEN** a syntax-only example whose Python program has an unclosed parenthesis
- **WHEN** the example runner runs
- **THEN** it reports the example as failed naming the file, and exits with failure

### Requirement: Pipeline examples follow the repository's rules
GitHub workflow examples SHALL meet the rules for the repository's own workflows: only GitHub-owned actions, pinned to the same full commit as the repository's CI uses; read-only permissions at the top level; never triggered by `pull_request_target`. Other CI files MUST parse as the YAML subset the workflow check reads. The checks MUST fail naming file and line otherwise.

#### Scenario: Pipeline examples conform
- **GIVEN** the example workflow and CI files
- **WHEN** the repository checks read them
- **THEN** no problem is reported

#### Scenario: Unpinned or outdated action
- **GIVEN** an example workflow that uses `actions/checkout@v5`, or a commit different from the repository's CI for that action
- **WHEN** the repository checks read it
- **THEN** the check fails and names the file and the line

#### Scenario: YAML outside the subset
- **GIVEN** an example CI file with a YAML anchor
- **WHEN** the repository checks read it
- **THEN** the check fails and names the file and the line

### Requirement: One pinned IdPify version
All examples SHALL name the same IdPify release version for images and downloads, and release archive names MUST follow the release naming `idpify_<version>_<os>_<arch>`. The checks MUST fail for `latest`, for two different versions, and for an archive name that does not follow the naming.

#### Scenario: Consistent version
- **GIVEN** examples that all name version `1.0.0`, in image tags, `v1.0.0` download URLs and `idpify_1.0.0_linux_amd64.tar.gz`
- **WHEN** the repository checks run
- **THEN** the version check passes

#### Scenario: Latest or mixed versions
- **GIVEN** one example using the image tag `latest` and two others naming `1.0.0` and `1.0.1`
- **WHEN** the repository checks run
- **THEN** the check fails and names each file with its version

#### Scenario: Wrong archive name
- **GIVEN** an example that downloads `idpify-linux-amd64.tar.gz`
- **WHEN** the repository checks run
- **THEN** the check fails and names the expected archive name

### Requirement: Examples hold no secrets or personal details
The examples SHALL contain no private key, no home-directory path and no e-mail address outside the reserved example domains, and secret-like settings (admin password, client secret, test API key, provisioning token, registration token, signing key) MUST be environment variable references. The checks MUST fail naming the file and line otherwise.

#### Scenario: Clean examples
- **GIVEN** examples whose secrets are variable references with test values marked as test-only
- **WHEN** the repository checks run
- **THEN** the hygiene check passes

#### Scenario: Private key or personal path
- **GIVEN** an example holding a PEM private key block, and another with a path under `/home/`
- **WHEN** the repository checks run
- **THEN** the check fails and names both files and lines

#### Scenario: Literal secret
- **GIVEN** an example configuration with a literal `client_secret`
- **WHEN** the repository checks run
- **THEN** the check fails and names the file and the setting

### Requirement: Example dependencies are pinned and stay out of the module
Example code in Go SHALL use only the standard library. Python requirements MUST give an exact version and a hash for every package, and Node examples MUST pin exact versions with a lockfile. The checks MUST fail, naming the file, for an unpinned package; the module MUST keep no third-party requirement.

#### Scenario: Pinned dependencies
- **GIVEN** example Python requirements with `==` versions and hashes, and a Node example with exact versions and a lockfile
- **WHEN** the repository checks run
- **THEN** the dependency check passes and the module requires no module

#### Scenario: Unpinned package
- **GIVEN** an example requirements line `msal>=1.0` without a hash, and a Node example with `"^1.0.0"` or no lockfile
- **WHEN** the repository checks run
- **THEN** the check fails and names each file and package

### Requirement: README links the examples
The README SHALL have an Examples section that links the examples index, and every link into the examples folder from the README or a page under `docs/` MUST name an example that exists. The checks MUST fail, naming the link, otherwise.

#### Scenario: Links resolve (examples)
- **GIVEN** the README with an Examples section, and the pages under `docs/` with quick starts that link their examples
- **WHEN** the repository checks run
- **THEN** the link check passes

#### Scenario: Broken link
- **GIVEN** a README link to an example directory that does not exist, or no Examples section
- **WHEN** the repository checks run
- **THEN** the check fails and names the link or the missing section

#### Scenario: Broken link in a docs page
- **GIVEN** a page under `docs/` linking `../examples/no-such-example/`
- **WHEN** the repository checks run
- **THEN** the check fails and names the page and the link

### Requirement: A changelog lists every release
The repository SHALL have a `CHANGELOG.md` whose sections are `## [X.Y.Z] - YYYY-MM-DD`, one per stable version, newest first, optionally preceded by `## [Unreleased]`. The repository checks MUST refuse a missing changelog, any other level-two heading, a version listed twice or out of order, an impossible date, a relative link, and a notes file whose version has no section, and SHALL name the problem.

#### Scenario: The repository's changelog
- **WHEN** the repository checks run on the repository
- **THEN** the changelog passes and has a section for every notes file's version

#### Scenario: Changelog problems
- **GIVEN** a changelog with `## [1.0.0] - 2026-12-01` above `## [1.1.0] - 2026-12-14`, a section `## [1.0.1] - 2026-13-01`, a heading `## Version 2`, and a link to `docs/faults.md`
- **WHEN** the repository checks run
- **THEN** they fail and name the order, the date, the heading and the link

#### Scenario: Notes file without a changelog section
- **GIVEN** a notes file for `v1.2.0` and a changelog without a `1.2.0` section
- **WHEN** the repository checks run
- **THEN** they fail and name `v1.2.0.md`

#### Scenario: No changelog
- **GIVEN** a repository without `CHANGELOG.md`
- **WHEN** the repository checks run
- **THEN** they fail and name `CHANGELOG.md`

### Requirement: The OpenSpec CLI in CI is checked by its hash
The CI job that validates the specs MUST install the OpenSpec CLI as the release's standalone binary for a named version and check it against a SHA-256 written in the workflow before running it. No workflow SHALL run a package through `npx`, which resolves its dependencies afresh on each run.

#### Scenario: OpenSpec CLI checked by its hash
- **GIVEN** the repository's `ci.yml`
- **WHEN** its `openspec` job's step "Install the OpenSpec CLI" and the whole file are read
- **THEN** the step downloads from `https://github.com/Fission-AI/OpenSpec/releases/download/v…` and runs `sha256sum -c`, and the file has no `npx`

### Requirement: The required Go version has the standard library's fixes
The `go` directive in `go.mod` MUST name a patch release (`1.27.5`, not `1.27`) that has the standard library's latest security fixes the code reaches, so a toolchain that is older fetches that release before it builds, and the README MUST state the same version as the one needed to build from source.

#### Scenario: The required Go version has the standard library's fixes
- **GIVEN** the repository
- **WHEN** `go.mod` and the README are read
- **THEN** the `go` directive is a patch version such as `1.27.5`, and the README says "Go 1.27.5 or newer"
