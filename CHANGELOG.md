# Changelog

All notable changes to EXACT are documented here.

## [1.1.0] - 2026-12-23

### Added
- Schema version 2 for new events while retaining read and verification support for existing schema version 1 ledgers.
- Consistent lock-protected read snapshots and strict rejection of duplicate JSON keys and non-finite JSON numbers.
- Restrictive permissions for newly created ledger/evidence directories and files on POSIX systems; existing operator-provided directories are left unchanged.
- Transfer validation that requires both outgoing and receiving custodians for new events.
- Case-filtered evidence register output through `exact list --case ID`.
- Expanded 25-test suite for concurrent registration, CLI end-to-end execution, schema compatibility, duplicate JSON keys, unsafe filenames, exact filename preservation, tamper-blocked custody events, path containment, and storage permissions.
- CI coverage for Python 3.11 through 3.15, superseded-run cancellation, manual dispatch, per-job timeouts, and a two-job parallelism limit.

### Changed
- Hardened event validation for identifiers, timestamps, UUIDs, hashes, metadata types, file sizes, and storage paths.
- Verify the referenced evidence copy before appending each custody event; reject the append if its file is missing or has changed.
- Preserve original evidence file names exactly while rejecting control characters and path separators before any copy.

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
