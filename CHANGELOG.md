# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] — 0.12.0 Windows 11 diagnostics edition

This entry describes the `windows11-diagnostics` branch. Older entries below describe the original project's releases, including functionality that is absent from this edition.

### Added

- Read-only ETW session/provider inventory with bounded enumeration, permission-aware diagnostics, providerless session rows, and exact full-context association checks.
- Service Control Manager driver-service inventory and FltLib file-system filter metadata inventory, without internal kernel callback enumeration.
- A bounded PE32/PE32+ parser and self-process DLL comparison of the first 16 bytes of named executable exports, with image-identity checks and explicit relocation exclusions.
- A CLI with collector selection, UTF-8 JSON reports, and distinct complete, partial/unavailable, and fatal/argument/output exit codes.
- Portable tests for JSON serialization, ETW records and associations, inventory parsing, and malformed PE exports, relocations, and bounds.
- CMake builds for Visual Studio 2022 v143 / Windows SDK x64; Debug and Release Windows CI with executable, documentation, and smoke-report artifacts.
- An explicit Windows 11 26H2 x64 desktop-validation checklist. Validation on that exact desktop release remains pending.

### Changed

- Replaced the original UI with asynchronous collector tabs, sortable tables, visible scope/errors, and per-report JSON export.
- Reframed DLL entry differences as observations rather than proof of malicious hooks; disk files are comparison baselines, not authenticated clean images.
- Replaced outdated driver-loading and security-setting instructions with a user-mode build and diagnostics workflow.
- Preserved original attribution, Apache 2.0 licensing, and original source history on `master`.

### Removed

- Telemetry suppression, ETW/provider disabling, hook restoration, kernel callback modification, and the legacy custom kernel driver project from this edition.
- Requirements for WDK, test signing, or changes to driver signature enforcement, Secure Boot, or Memory Integrity.

## [0.11.0] - 2021-03-10

### Added

- Added support for Windows 10 20H2.

### Changed

- Fixed code correctness issues (h/t to [@JohnLaTwC](https://twitter.com/JohnLaTwC)).

## [0.10.0] - 2020-08-31

### Added

- Added column sorting for tables.
- Added highlighting for more ETW providers.

### Changed

- Notable list items will appear on top by default.
- Fixed bug where device handles were not closed after usage (h/t to [@DanShaqFu](https://twitter.com/DanShaqFu/status/1299322813640253442)).

## [0.9.1] - 2020-07-31

### Changed

- Fixed elevation check so the driver loads when the SYSTEM account is used.

## [0.9.0] - 2020-07-31

### Added

- Initial release.

[0.11.0]: https://github.com/jthuraisamy/TelemetrySourcerer/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jthuraisamy/TelemetrySourcerer/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/jthuraisamy/TelemetrySourcerer/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/jthuraisamy/TelemetrySourcerer/releases/tag/v0.9.0
