# EXACT progress

## Current status

EXACT is a local-first evidence integrity and custody CLI. Package and CLI version are now `1.1.1`. The repository contains 28 unit tests and CI coverage for Python 3.11 through 3.15.

GitHub Actions run [#51233184973](https://github.com/ATULPANDEYIITR/EXACT_Evidence_Integrity_and_Custody_Tracking_System/actions/runs/51233184973) completed successfully on the implementation and test commit `80707042f3c689e4ab0afce2c5492e57006aa7f8`: all five Python versions passed package installation, Ruff, compilation, 28 unit tests, CLI help, and CLI version. A final 1.1.1 version/changelog/progress commit follows that tested implementation; its own CI run must also pass before the patch version is considered fully verified.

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
- Applied restrictive POSIX permissions only to directories created by EXACT. Existing operator-provided parent directories and custom evidence-store directories retain their original permissions. Evidence item directories and managed files created by EXACT receive restrictive permissions.
- Changed `verify` to fail clearly when the ledger file does not exist.
- Added case filtering using `exact list --case CASE-ID`.
- Added 28 unit tests covering schema compatibility, file and ledger tampering, custody blocking, concurrent registration, filename edge cases, permissions, missing ledgers, case filtering, and the CLI end-to-end workflow.
- Added package and CLI version `1.1.1`, updated README, PLAN, CHANGELOG, and CI.
- Expanded CI to Python 3.11, 3.12, 3.13, 3.14, and 3.15. CI supports manual dispatch, cancels superseded runs, has a 10-minute job timeout, limits matrix parallelism to two jobs, and checks CLI help and version.
- Preserved the initial repository state on the `backup-before-agent` branch.

## Verification

- The implementation commit passed all five CI matrix jobs: Python 3.11, 3.12, 3.13, 3.14, and 3.15. Each job passed package installation, Ruff lint, compilation, all 28 unit tests, CLI help, and CLI version. [Successful five-version run](https://github.com/ATULPANDEYIITR/EXACT_Evidence_Integrity_and_Custody_Tracking_System/actions/runs/51233184973).
- The final version-bump and release-notes commit triggers a new CI run; its result must be checked separately.
- A local fresh clone could not be completed because direct `github.com` network access is unavailable in this execution environment. GitHub-hosted runners perform clean checkouts for CI.

## Decisions

- Python remains the supported implementation. C++/CMake print-only scaffold was removed.
- Runtime dependencies remain zero; setuptools is the build backend and Ruff is an optional development dependency.
- The application remains a local CLI. No service, database, remote storage, or paid deployment has been introduced.
- Hash chaining is described as tamper-evident, not immutable, signed, or legally sufficient.
- `DISPOSE` records a custody event only; EXACT does not delete evidence files or ledger entries.
- Existing operator-provided directories are not chmodded by EXACT. Administrators must verify their own ACLs and storage policies.
- The available GitHub connector can create a backup branch but cannot create Git tags or releases. The requested backup tag and a 1.1.1 release tag have not been created.

## Pending / limitations

- Confirm the CI run for the final 1.1.1 commit.
- Complete a separate local fresh-clone and README-only installation/smoke test when direct GitHub access is available.
- Obtain legal, forensic, security, and records-management review before operational use. EXACT is not a certified forensic evidence-management platform.
- Production readiness still requires authenticated operator identities, digital signatures, trusted timestamps, encryption at rest, immutable retention, centralized authorization/auditing, Windows ACL verification, and organizational validation.
- No live deployment is applicable to the current local CLI.
