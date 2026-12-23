# EXACT progress

## Current status

The local-first evidence integrity and custody CLI is implemented and pushed to `main` as package version `1.1.0`. The current repository contains 25 unit tests and a five-version CI matrix for Python 3.11 through 3.15. The final verification run is triggered by pushes and was pending in the hosted runner queue at the time of this update; no passing result is claimed for the 1.1.0 refinement until that run completes.

The `backup-before-agent` branch still points to the original pre-change commit `0ca1ab29a9cc93f14d512b19c6227af1f08820fd`.

## Completed

- Replaced the starter print-only program with an installable Python CLI for evidence registration, managed file copies, custody events, case-filtered evidence listing, item history, and integrity verification.
- Added streaming SHA-256 checks and an append-only JSON Lines ledger linked by event hashes.
- Added schema version 2 for new events while retaining validation and reading support for legacy schema version 1 ledgers.
- Added consistent lock-protected ledger read snapshots and exclusive append locking.
- Rejected duplicate JSON keys, non-finite JSON numbers, invalid identifiers, UUIDs, timestamps, event metadata, invalid sizes, path traversal, unsafe filenames, and malformed custody events.
- Required both outgoing and receiving custodian identities for new transfer records.
- Re-verified the managed evidence file before appending a custody event; missing or changed evidence blocks that append.
- Preserved original source filenames exactly, including edge spaces, and reject control characters and path separators before copying.
- Restricted the ledger parent, evidence store, and evidence item directories on POSIX systems, with owner-only file permissions. Windows ACL review remains a deployment requirement.
- Added case filtering using `exact list --case CASE-ID`.
- Added 25 unit tests covering schema compatibility, file and ledger tampering, custody blocking, concurrent registration, filename edge cases, permissions, case filtering, and the CLI end-to-end workflow.
- Added Python package version `1.1.0`, updated README, PLAN, CHANGELOG, and CI.
- Expanded CI to Python 3.11, 3.12, 3.13, 3.14, and 3.15. CI now supports manual dispatch, cancels superseded runs, has a 10-minute job timeout, limits matrix parallelism to two jobs, and checks the CLI version.
- Preserved the initial repository state on the `backup-before-agent` branch.

## Verification

- Earlier baseline CI passed on Python 3.11, 3.12, and 3.13 for the first implementation, before the 1.1.0 hardening changes. [Baseline run](https://github.com/ATULPANDEYIITR/EXACT_Evidence_Integrity_and_Custody_Tracking_System/actions/runs/51227818612).
- The 1.1.0 five-version matrix is configured to run lint, compilation, all unit tests, CLI help, and CLI version checks. The latest final result must be checked in GitHub Actions; a queued run is not a pass.
- A local fresh clone could not be completed because direct `github.com` network access is unavailable in this execution environment. GitHub-hosted runners perform clean checkouts for CI.

## Decisions

- Python remains the supported implementation. C++/CMake print-only scaffold was removed.
- Runtime dependencies remain zero; setuptools is the build backend and Ruff is an optional development dependency.
- The application remains a local CLI. No service, database, remote storage, or paid deployment has been introduced.
- Hash chaining is described as tamper-evident, not immutable, signed, or legally sufficient.
- `DISPOSE` records a custody event only; EXACT does not delete evidence files or ledger entries.
- The available GitHub connector can create a backup branch but cannot create Git tags or releases. The requested backup tag and a 1.1.0 release tag have not been created.

## Pending / limitations

- Confirm completion of the final five-version CI run against the latest `main` commit.
- Complete a separate local fresh-clone and README-only installation/smoke test when direct GitHub access is available.
- Obtain legal, forensic, security, and records-management review before operational use. EXACT is not a certified forensic evidence-management platform.
- Production readiness still requires authenticated operator identities, digital signatures, trusted timestamps, encryption at rest, immutable retention, centralized authorization/auditing, Windows ACL verification, and organizational validation.
- No live deployment is applicable to the current local CLI.
