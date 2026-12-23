# EXACT implementation plan

## Definition of done

- [x] Define a focused, local-first evidence integrity and custody workflow.
- [x] Register a digital file with case/evidence identifiers, operator, collection metadata, size, and SHA-256.
- [x] Preserve a managed copy of every registered file.
- [x] Record custody actions as append-only events.
- [x] Link events with a verifiable SHA-256 hash chain.
- [x] Verify event order, links, event hashes, evidence hashes, and file sizes.
- [x] Reject unknown evidence references, case mismatches, duplicate identifiers, unsafe storage paths, and invalid source filenames.
- [x] Preserve source filenames exactly and provide case-filtered register views.
- [x] Re-check the registered evidence copy before appending custody events.
- [x] Provide list and history views with actionable error messages.
- [x] Add automated tests for expected behavior, tampering, concurrent registrations, CLI workflows, and legacy ledger compatibility.
- [x] Add strict JSON parsing, schema-versioned validation, and consistent lock-protected read snapshots.
- [x] Apply restrictive permissions to directories and files created by EXACT without modifying existing operator-provided directories.
- [x] Reject verification when the ledger file does not exist.
- [x] Add CI for Python 3.11 through 3.15 with superseded-run cancellation, manual dispatch, timeouts, and CLI version verification.
- [x] Document installation, operations, configuration, architecture, security boundaries, and troubleshooting.
- [ ] Run a fresh clone, installation, test suite, and CLI smoke test in an environment with GitHub network access.
- [ ] Validate the workflow with the organization's forensic, security, legal, and records-management stakeholders before any operational deployment.

## Milestones

1. **M1 - Core ledger:** standard-library CLI, evidence copy, SHA-256 metadata, append-only custody events, and hash-chain verification.
2. **M2 - Safety and tests:** strict JSON parsing, schema-versioned validation, path containment, permissions, consistent snapshots, concurrency tests, custody-time evidence rechecks, filename validation, tamper detection, and automated unit tests.
3. **M3 - Delivery:** packaging metadata, multi-version CI, documentation, and changelog.
4. **M4 - Operational readiness:** independent storage controls, identity and signing, trusted timestamps, retention, authorization, and formal validation. M4 is intentionally outside the current local CLI scope and must not be inferred from M1-M3 completion.

## Prioritization decisions

- Prefer Python 3.11+ and the standard library because the starter already contains a Python entry point and reliable file hashing is available through `hashlib`.
- Keep the first release local-first. No hosted service, database, or paid dependency is introduced.
- Remove the unused C++/CMake print-only scaffold so there is one supported implementation and one documented entry point.
- Do not describe a hash chain as a digital signature, trusted timestamp, immutable storage, or legal proof.
