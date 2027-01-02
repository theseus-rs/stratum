# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/theseus-rs/stratum/releases/tag/v0.1.0) - 2027-01-02

### Added

- implement LIR, 83-ISA codegen, stratum-lir CLI, and C driver integration
- implement MIR, HIR semantic resolution, optimizer, interpreter, and stratum-mir CLI
- implement ASM IR, 83 ISA backends, GAS frontend, and emulators
- initial backend implementation
- add C dialects
- initial C frontend and HIR
- improve error messages

### Fixed

- correct windows snapshot test failures
- address remaining review findings and Rust 1.101.0 lints

### Other

- update dependencies and third-party notices
- Merge pull request #11 from theseus-rs/update-dist-config
- update documentation for C dialects
- update dist config
- update Web doc configuration
- correct cargo doc check
