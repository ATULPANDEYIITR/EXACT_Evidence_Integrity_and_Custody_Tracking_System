# Changelog

All notable changes to EXACT are documented here.

## [1.0.0] - 2026-12-23

### Added
- Local-first command-line workflow for registering digital evidence and recording custody events.
- Managed evidence copies with streaming SHA-256 hashes and file-size metadata.
- Append-only JSON Lines ledger with sequential SHA-256 hash chaining.
- Full integrity verification, evidence register, and per-item custody history.
- Input validation, portable storage-path checks, and lock-file protection for concurrent writers.
- Standard-library unit tests, Python packaging metadata, and GitHub Actions CI.
- Documentation covering installation, commands, configuration, architecture, security limitations, and troubleshooting.

### Removed
- Print-only C++ and CMake initialization scaffold; Python is the supported application implementation.
