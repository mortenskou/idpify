# Versions and upgrades

What an IdPify version number promises, so you can tell which upgrades are safe for your pipeline. How the release files and image tags are named is under [Install](../README.md#install).

- [Version numbers](#version-numbers)
- [What counts as a breaking change](#what-counts-as-a-breaking-change)
- [What does not](#what-does-not)
- [Deprecations](#deprecations)
- [Pre-releases](#pre-releases)
- [Tags never move](#tags-never-move)

## Version numbers

IdPify follows [semantic versioning](https://semver.org) from 1.0.0, the first release. A version is `MAJOR.MINOR.PATCH`:

- a **major** release (2.0.0) may have breaking changes;
- a **minor** release (1.4.0) adds things and keeps everything that worked working;
- a **patch** release (1.4.2) only fixes.

So pinning `1.4` (the image tag) or upgrading within major version 1 is safe for a setup that works today. Read the [changelog](../CHANGELOG.md) before moving to a new major version. Only the newest release gets fixes (see [`SECURITY.md`](../SECURITY.md)).

## What counts as a breaking change

A change is breaking when it can make a working setup, app or test fail after the upgrade, with no change on your side. That includes:

- a configuration key that is removed or renamed, or whose meaning or default changes;
- a command-line flag or environment variable (such as `IDPIFY_CONFIG`) that is removed or behaves differently;
- an endpoint path or parameter that is removed or renamed, or a change to the shape of an endpoint's answer (its fields, their types, status codes);
- a call of the test API that is removed or changed;
- a fault, emulation profile or other name you set in the configuration that is removed or renamed;
- the image name, image tags or archive names;
- a data file or sessions file written by an earlier version that no longer loads.

Breaking changes come only in a major release.

## What does not

These come in minor or patch releases:

- additions: new configuration keys whose defaults keep today's behaviour, new endpoints, faults, profiles and test API calls;
- a clearer message, log line or error description;
- fixes that make IdPify follow a standard more closely, or emulate its provider more faithfully;
- security fixes.

A fix can still change behaviour that a test happened to rely on, such as a claim that was wrong before. When a test may notice, the [changelog](../CHANGELOG.md) and the release notes say so under "Changed".

## Deprecations

A setting to be replaced is deprecated in a minor release: it keeps working as before, and the documentation names its replacement. It is removed only in the next major release.

## Pre-releases

Release candidates and earlier previews are tagged `-alpha.N`, `-beta.N` or `-rc.N`, with N counting from 1, such as `v1.0.0-rc.1`. They sort before the release they lead to. A pre-release gets only its full version as image tag, so `latest` and `1.0` never point to one. The release workflow refuses any other form, and any tag before 1.0.0.

## Tags never move

A published tag is never moved or pushed again: the Go module proxy keeps the first content of a version forever, and so may your image cache. A mistake in a release is fixed with a new patch version.
