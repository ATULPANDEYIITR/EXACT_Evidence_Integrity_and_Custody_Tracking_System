# EXACT progress

## Current status

Core CLI, tests, packaging metadata, documentation, and CI configuration are committed to `main`. GitHub repository access permits reads and pushes. A `backup-before-agent` branch points to the pre-change default-branch commit.

## Completed

- Inspected the default branch, README, tracked files, latest commit, visible branches, issues, and pull requests.
- Confirmed the starting repository was an initialization scaffold: Python and C++ entry points printed only a success message.
- Added a Python 3.11+ CLI for evidence registration, custody events, evidence listing/history, and integrity verification.
- Added managed file copies, streaming SHA-256, canonical event hashing, sequential event links, and lock-file protection for concurrent writers.
- Added validation for identifiers, case matching, custody actions, transfer recipients, portable evidence paths, and timezone-aware collection timestamps.
- Added 9 unit tests covering registration, transfers, tampering, unknown evidence, case mismatch, duplicate identifiers, timezones, and path containment.
- Added usage, architecture, security-boundary, and troubleshooting documentation.
- Added Python packaging metadata and a CI workflow for linting, compilation, unit tests, and CLI checks.
- Removed the unused C++ and CMake starter scaffold.

## Decisions

- Python is the supported implementation because the starter contains `main.py`.
- Runtime dependencies are intentionally zero; setuptools is used as the build backend and Ruff is an optional development dependency.
- The repository remains a local CLI. No web service, database, remote storage, or deployment target was inferred.
- Hash chaining is described as tamper-evident, not immutable or legally sufficient.
- The GitHub connector can create a backup branch but does not expose Git tag creation or local clone/test execution. The backup branch is not represented as a tag.

## Pending / limitations

- Run GitHub Actions after the workflow is committed; no CI result is claimed until a run exists.
- Fresh clone and push testing cannot run in this execution environment because direct `github.com` network resolution is unavailable; repository writes were made with the connected GitHub access.
- No live deployment is applicable to this local CLI.
- True tag `backup-before-agent` remains unavailable through the exposed connector actions; backup branch `backup-before-agent` was created instead.
- Operational validation requires organization-specific legal, forensic, security, and records-management review.
