# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

* * *

## [Unreleased]

## [1.0.2] - 2026-12-26

### Changed

- Gradle dependency updates
- `BCryptHash()` now accepts a cost factor from 4 to 30, matching the bundled jBCrypt library. It was limited to 5 to 10, which made it impossible to match existing cost 12 hashes. The default cost is still 10
- GitHub Actions: replaced the deprecated `gradle/gradle-build-action` with `gradle/actions/setup-gradle` and moved the format check off the retired `ubuntu-20.04` runner and onto `spotlessCheck` only (the CommandBox step ran a `format:check` script that does not exist), updated `actions/checkout` and `actions/setup-java` to v5, and made the pull request workflow run once per PR (it also triggered on push) with cancel-in-progress concurrency

### Fixed

- BL-1340 - Fix alias for VerifySCryptHash
- BL-1339 - Add support for ACF stripping scrypt version prefix from hashes

## [v1.0.1] - 2025-03-01

### Fixed

- Fixes for accepted Argon Hash variants

## [v1.0.0] - 2024-06-20

### Added

- Initial release of module

[unreleased]: https://github.com/ortus-boxlang/bx-password-encrypt/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/ortus-boxlang/bx-password-encrypt/compare/430908d70128161f8b636dc80582424e07dfeb74...v1.0.2
