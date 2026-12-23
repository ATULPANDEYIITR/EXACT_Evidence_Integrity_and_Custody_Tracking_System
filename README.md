# EXACT: Evidence Integrity and Custody Tracking System

EXACT is a local-first command-line application for registering digital evidence, preserving a managed copy, recording custody events, and checking file integrity. It uses only the Python standard library at runtime.

> **Operational boundary:** EXACT is an integrity and record-keeping aid, not a certified forensic evidence-management platform. SHA-256 and a local hash chain can reveal changes to stored bytes and ledger entries. They do not establish who created an item, prove when an event occurred, provide non-repudiation, or replace signed forms, trusted timestamping, write-once retention, validated forensic acquisition, access controls, or jurisdiction-specific procedures. Use approved organizational procedures and independently protected backups for real investigations.

## Capabilities

- Register a digital file with a case identifier, evidence identifier, operator, description, collection time, byte count, and SHA-256 digest.
- Copy the source file into a managed evidence directory so later changes to the original source do not alter the registered copy.
- Record custody events: `TRANSFER`, `ACCESS`, `ANALYZE`, `SEAL`, `RELEASE`, `RETURN`, and `DISPOSE`. `DISPOSE` records a disposal event only; EXACT never deletes registered evidence files or ledger entries.
- Append every event to a JSON Lines ledger linked by SHA-256 hashes.
- Verify sequence numbers, previous-event links, event hashes, evidence file hashes, and file sizes.
- Display an evidence register and the full event history for one evidence identifier.
- Run locally without a database server, network connection, or third-party runtime package.

## Requirements

- Python 3.11 or newer.
- Windows, macOS, or Linux.
- No database server or third-party runtime package is required.

## Installation

Create and activate a virtual environment from the repository root:

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

On macOS or Linux:

```bash
source .venv/bin/activate
```

Install the package:

```bash
python -m pip install --upgrade pip
python -m pip install .
```

The `exact` command is installed in the active environment. You can also run the source launcher with `python main.py`.

## Quick start

Create the ledger:

```bash
exact init
```

Register a digital evidence file. EXACT generates an evidence identifier unless `--evidence-id` is supplied:

```bash
exact add ./sample-evidence.pdf --case CASE-2026-001 --actor "Officer A" --description "Recovered PDF document"
```

Record a transfer to another custodian, replacing `EVIDENCE_ID` with the identifier printed by the add command:

```bash
exact record EVIDENCE_ID --case CASE-2026-001 --actor "Officer A" --action TRANSFER --from "Officer A" --to "Officer B" --location "Evidence room" --note "Sealed handover"
```

List registered items across all cases:

```bash
exact list
```

Limit the register to one case:

```bash
exact list --case CASE-2026-001
```

Show one item's full history:

```bash
exact show EVIDENCE_ID
```

Verify the complete ledger and all stored evidence files:

```bash
exact verify
```

Before appending a custody event, EXACT also re-hashes the referenced managed evidence copy and refuses the append if the file is missing or has changed. A successful full verification prints `VERIFIED` and the event and evidence counts. A verification failure exits with status `2` and identifies the affected ledger line or evidence item. Running `verify` against a missing ledger is an error; initialize it first with `exact init`. Do not continue adding records to a ledger that fails verification; preserve it for examination and restore from an independently protected copy under your organization's procedure.

## Commands

| Command | Purpose |
|---|---|
| `exact init` | Create an empty ledger if it does not exist. |
| `exact add FILE --case ID --actor NAME` | Copy and register a digital evidence file. |
| `exact record ID --case ID --actor NAME --action ACTION` | Append a custody event. |
| `exact list [--case ID]` | Print all registered evidence records, optionally filtered to one case. |
| `exact show ID` | Print registration and custody events as JSON. |
| `exact verify` | Verify the chain and every registered evidence copy. |
| `exact --help` | Display command help. |
| `exact --version` | Display the installed version. |

`TRANSFER` requires both `--from` and `--to` so the outgoing and receiving custodians are explicit. `--location`, `--purpose`, and `--note` provide additional factual context. Evidence and case identifiers are limited to 1-64 letters, digits, dots, underscores, or hyphens and must begin with a letter or digit.

## Configuration

The default ledger is `.exact/ledger.jsonl`; evidence copies are stored under `.exact/evidence/`. Override the ledger with a global option placed before the subcommand:

```bash
exact --ledger ./case-data/ledger.jsonl init
```

Or set `EXACT_LEDGER_PATH` in the process environment. See [`.env.example`](.env.example) for the variable name. EXACT does not automatically load `.env` files; set environment variables through your shell or deployment environment. An optional `--evidence-store` path must resolve inside the ledger's parent directory so relative paths remain portable and can be checked for traversal.

## Data model and architecture

- `main.py`: command-line interface, argument validation, evidence storage, SHA-256 streaming, canonical event hashing, hash-chain validation, and evidence queries.
- `.exact/ledger.jsonl`: append-only event stream. Each event stores its sequence, UTC timestamp, actor, action, case and evidence identifiers, details, previous hash, and event hash.
- `.exact/evidence/`: copied evidence files, grouped by evidence identifier.
- `tests/`: standard-library unit tests for registration, custody, chain tampering, file tampering, invalid operations, concurrent registration, and CLI workflows.
- `pyproject.toml`: packaging metadata and optional lint dependency.
- `.github/workflows/ci.yml`: test, lint, compile, and CLI checks across the supported Python matrix.

Ledger reads and writes share a lock file so readers receive a consistent snapshot while an append is in progress. Duplicate JSON object keys and non-finite JSON numbers are rejected. New events use ledger schema version 2. Existing schema version 1 ledgers remain readable, and a mixed ledger can contain both versions. New `TRANSFER` events require both outgoing and receiving custodian identities. Each event hash is `SHA256(canonical_json(event_without_event_hash))`. The next event includes the previous event hash. The first event links to 64 zeroes. Evidence is hashed in 1 MiB chunks, and the stored copy is re-hashed during verification.

## Security and handling guidance

- Keep the evidence store and ledger on access-controlled storage. Restrict write access and protect independent backups.
- On POSIX systems, EXACT creates new ledger/evidence directories with owner-only access (`0700`) and ledger/evidence files with owner-only read/write permissions (`0600`). Existing parent directories and custom evidence-store directories are not chmodded by EXACT. Verify their access permissions yourself before storing sensitive material. Apply and verify appropriate NTFS ACLs on Windows; POSIX mode bits are not a substitute for Windows access-control review. Apply and verify appropriate NTFS ACLs on Windows; POSIX mode bits are not a substitute for Windows access-control review.
- Do not store credentials, unnecessary personal data, or unrelated case material in event notes.
- Treat the source file, managed copy, ledger, system clock, operator identity, and storage system as separate trust boundaries.
- The application does not encrypt evidence at rest, authenticate operators, sign events, provide trusted timestamps, or prevent an administrator from rewriting the entire ledger and recomputing hashes.
- A local JSON Lines ledger is not a substitute for a case-management system, forensic acquisition tooling, secure audit infrastructure, or required forms and approvals.
- Registration preserves the source file name exactly and rejects control characters and path separators before copying. It copies the selected file; it does not image an entire device or prove the selected file was acquired correctly.
- Validate the workflow with your information-security, legal, forensic, and records-management stakeholders before operational use.

## Development and tests

Install the optional development dependency and run the checks:

```bash
python -m pip install ".[dev]"
ruff check main.py tests
python -m compileall -q tests main.py
python -m unittest discover -s tests -v
exact --help
```

The GitHub Actions workflow runs linting, compilation, unit tests, and CLI help checks on Python 3.11, 3.12, 3.13, 3.14, and 3.15.

## Troubleshooting

- **`exact` is not recognized:** activate the virtual environment or run `python main.py` from the repository root.
- **Unknown evidence identifier:** register the file first and use the identifier printed by `exact add`.
- **Ledger is locked:** wait for the process using it to finish. If no process is active, inspect and remove the stale `.lock` file only after confirming it is safe to do so.
- **Hash mismatch or missing evidence:** stop writing to the ledger, preserve the affected files, and investigate against an independently protected copy.
- **Evidence-store path rejected:** place the store under the parent directory of the ledger. This ensures relative evidence paths are portable and checked for path traversal.
- **Invalid identifier:** use 1-64 letters, digits, dots, underscores, or hyphens, starting with a letter or digit.

## Deployment

EXACT is currently a local CLI. It has no hosted service, web interface, remote database, or automated deployment target. For controlled organizational use, package it in a managed environment with role-based access control, encrypted storage, central audit collection, independent backups, trusted time, and approved retention controls before use with operational evidence.

## Project status

See [`PLAN.md`](PLAN.md), [`PROGRESS.md`](PROGRESS.md), and [`CHANGELOG.md`](CHANGELOG.md) for scope, implementation milestones, and release history.
