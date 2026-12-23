"""EXACT: Evidence Integrity and Custody Tracking System.

A local-first evidence register with SHA-256 file verification and a hash-chained
custody ledger. This is an integrity aid, not a certified forensic platform.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Sequence

__version__ = "1.0.0"

GENESIS_HASH = "0" * 64
CHUNK_SIZE = 1024 * 1024
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CUSTODY_ACTIONS = {"TRANSFER", "ACCESS", "ANALYZE", "SEAL", "RELEASE", "RETURN", "DISPOSE"}


class LedgerError(Exception):
    """Base error for ledger and evidence operations."""


class IntegrityError(LedgerError):
    """Raised when a ledger or stored evidence item fails verification."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _event_hash(event: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(canonical_json(unsigned)).hexdigest()


def validate_identifier(value: str, label: str) -> str:
    if not _ID_PATTERN.fullmatch(value or ""):
        raise LedgerError(
            f"Invalid {label}. Use 1-64 letters, digits, dots, underscores or hyphens; "
            "the first character must be a letter or digit."
        )
    return value


def _ledger_base(ledger_path: Path) -> Path:
    return ledger_path.expanduser().resolve().parent


def _acquire_lock(lock_path: Path, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while True:
        try:
            descriptor = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(descriptor, f"pid={os.getpid()} time={utc_now()}\n".encode("ascii"))
            return descriptor
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise LedgerError(
                    f"Ledger is locked ({lock_path}). If no process is using it, remove the stale lock file."
                )
            time.sleep(0.05)


@contextmanager
def _ledger_lock(ledger_path: Path) -> Iterator[None]:
    lock_path = ledger_path.with_name(ledger_path.name + ".lock")
    descriptor = _acquire_lock(lock_path)
    try:
        yield
    finally:
        os.close(descriptor)
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass


def initialize_ledger(ledger_path: Path) -> bool:
    """Create an empty ledger. Return True when newly created."""
    ledger_path = ledger_path.expanduser()
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with _ledger_lock(ledger_path):
        if ledger_path.exists():
            if not ledger_path.is_file():
                raise LedgerError(f"Ledger path is not a regular file: {ledger_path}")
            return False
        with ledger_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.flush()
            os.fsync(handle.fileno())
        return True


def read_events(ledger_path: Path) -> list[dict[str, Any]]:
    ledger_path = ledger_path.expanduser()
    if not ledger_path.exists():
        return []
    if not ledger_path.is_file():
        raise LedgerError(f"Ledger path is not a regular file: {ledger_path}")
    events: list[dict[str, Any]] = []
    with ledger_path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            if not raw_line.strip():
                raise IntegrityError(f"Blank line in ledger at line {line_number}.")
            try:
                event = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise IntegrityError(f"Invalid JSON at ledger line {line_number}: {exc.msg}.") from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"Ledger line {line_number} is not a JSON object.")
            events.append(event)
    return events


def _validate_event_chain(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    previous_hash = GENESIS_HASH
    registered: dict[str, dict[str, Any]] = {}
    for expected_sequence, event in enumerate(events, start=1):
        line = expected_sequence
        required = {
            "schema_version", "sequence", "event_id", "timestamp", "actor", "action",
            "case_id", "evidence_id", "details", "prev_hash", "event_hash",
        }
        missing = required - event.keys()
        if missing:
            raise IntegrityError(f"Ledger line {line} is missing fields: {', '.join(sorted(missing))}.")
        if event["schema_version"] != 1:
            raise IntegrityError(f"Unsupported schema version at ledger line {line}.")
        if event["sequence"] != expected_sequence:
            raise IntegrityError(f"Invalid sequence at ledger line {line}: expected {expected_sequence}.")
        if event["prev_hash"] != previous_hash:
            raise IntegrityError(f"Hash-chain link mismatch at ledger line {line}.")
        if (
            not isinstance(event["details"], dict)
            or not isinstance(event["actor"], str)
            or not event["actor"].strip()
            or not isinstance(event["evidence_id"], str)
            or not isinstance(event["case_id"], str)
            or not isinstance(event["action"], str)
            or not isinstance(event["event_id"], str)
        ):
            raise IntegrityError(f"Invalid event identity, actor, or details at ledger line {line}.")
        try:
            parsed_time = datetime.fromisoformat(str(event["timestamp"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise IntegrityError(f"Invalid timestamp at ledger line {line}.") from exc
        if parsed_time.tzinfo is None:
            raise IntegrityError(f"Timestamp lacks a timezone at ledger line {line}.")
        computed_hash = _event_hash(event)
        if event["event_hash"] != computed_hash:
            raise IntegrityError(f"Event hash mismatch at ledger line {line}.")
        action = event["action"]
        evidence_id = event["evidence_id"]
        case_id = event["case_id"]
        if action == "EVIDENCE_REGISTERED":
            if evidence_id in registered:
                raise IntegrityError(f"Duplicate evidence identifier '{evidence_id}' at ledger line {line}.")
            for key in ("file_name", "storage_path", "sha256", "size_bytes"):
                if key not in event["details"]:
                    raise IntegrityError(f"Evidence registration at ledger line {line} lacks '{key}'.")
            if not re.fullmatch(r"[0-9a-f]{64}", str(event["details"]["sha256"])):
                raise IntegrityError(f"Invalid SHA-256 value at ledger line {line}.")
            registered[evidence_id] = event
        elif action == "CUSTODY_RECORDED":
            if evidence_id not in registered:
                raise IntegrityError(
                    f"Custody event at ledger line {line} references unknown evidence '{evidence_id}'."
                )
            if registered[evidence_id]["case_id"] != case_id:
                raise IntegrityError(f"Case identifier mismatch at ledger line {line}.")
            if event["details"].get("custody_action") not in CUSTODY_ACTIONS:
                raise IntegrityError(f"Invalid custody action at ledger line {line}.")
        else:
            raise IntegrityError(f"Unknown event action at ledger line {line}: {action!r}.")
        previous_hash = computed_hash
    return registered


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _stored_file_path(ledger_path: Path, relative_path: str) -> Path:
    relative = PurePosixPath(relative_path)
    if "\\" in relative_path or relative.is_absolute() or ".." in relative.parts:
        raise IntegrityError(f"Unsafe evidence storage path in ledger: {relative_path!r}.")
    base = _ledger_base(ledger_path)
    resolved = (base / Path(*relative.parts)).resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise IntegrityError(
            f"Evidence storage path escapes the ledger directory: {relative_path!r}."
        ) from exc
    return resolved


def verify_ledger(ledger_path: Path) -> dict[str, int]:
    """Verify the event chain and every registered evidence file."""
    events = read_events(ledger_path)
    registered = _validate_event_chain(events)
    for evidence_id, registration in registered.items():
        details = registration["details"]
        evidence_path = _stored_file_path(ledger_path, str(details["storage_path"]))
        if not evidence_path.is_file():
            raise IntegrityError(f"Stored evidence file is missing: {evidence_id} ({evidence_path}).")
        actual_hash, actual_size = _hash_file(evidence_path)
        if actual_hash != details["sha256"]:
            raise IntegrityError(f"Evidence hash mismatch: {evidence_id}.")
        if actual_size != details["size_bytes"]:
            raise IntegrityError(f"Evidence size mismatch: {evidence_id}.")
    return {"events": len(events), "evidence_items": len(registered)}


def _append_event(
    ledger_path: Path,
    *,
    actor: str,
    action: str,
    case_id: str,
    evidence_id: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    ledger_path = ledger_path.expanduser()
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with _ledger_lock(ledger_path):
        events = read_events(ledger_path)
        registered = _validate_event_chain(events)
        if action == "EVIDENCE_REGISTERED" and evidence_id in registered:
            raise LedgerError(f"Evidence identifier already exists: {evidence_id}.")
        if action == "CUSTODY_RECORDED":
            if evidence_id not in registered:
                raise LedgerError(
                    f"Unknown evidence identifier: {evidence_id}. Register it before recording custody."
                )
            if registered[evidence_id]["case_id"] != case_id:
                raise LedgerError("The supplied case identifier does not match the registered evidence.")
        previous_hash = events[-1]["event_hash"] if events else GENESIS_HASH
        event: dict[str, Any] = {
            "schema_version": 1,
            "sequence": len(events) + 1,
            "event_id": str(uuid.uuid4()),
            "timestamp": utc_now(),
            "actor": actor.strip(),
            "action": action,
            "case_id": case_id,
            "evidence_id": evidence_id,
            "details": details,
            "prev_hash": previous_hash,
        }
        event["event_hash"] = _event_hash(event)
        with ledger_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(canonical_json(event).decode("utf-8") + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return event


def register_evidence(
    ledger_path: Path,
    source_path: Path,
    *,
    case_id: str,
    actor: str,
    evidence_id: str | None = None,
    description: str = "",
    collected_at: str | None = None,
    evidence_store: Path | None = None,
) -> dict[str, Any]:
    """Copy a source file into managed storage and register its SHA-256 hash."""
    ledger_path = ledger_path.expanduser()
    source_path = source_path.expanduser()
    validate_identifier(case_id, "case identifier")
    if not actor or not actor.strip():
        raise LedgerError("Actor is required.")
    if not source_path.is_file():
        raise LedgerError(f"Evidence source is not a readable file: {source_path}")
    evidence_id = validate_identifier(evidence_id or str(uuid.uuid4()), "evidence identifier")
    base = _ledger_base(ledger_path)
    store = (evidence_store or (base / "evidence")).expanduser().resolve()
    try:
        store.relative_to(base)
    except ValueError as exc:
        raise LedgerError(
            "Evidence store must be inside the ledger directory so storage paths remain portable."
        ) from exc
    file_name = source_path.name
    if not file_name or file_name in {".", ".."}:
        raise LedgerError("Evidence source must have a valid file name.")
    if collected_at is not None:
        try:
            parsed_collection_time = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise LedgerError("Collection time must be a valid ISO 8601 timestamp.") from exc
        if parsed_collection_time.tzinfo is None:
            raise LedgerError("Collection time must include a timezone, such as Z or +05:30.")
    store.mkdir(parents=True, exist_ok=True)
    destination_dir = store / evidence_id
    try:
        # Exclusive directory creation reserves this identifier across processes.
        destination_dir.mkdir(exist_ok=False)
    except FileExistsError as exc:
        raise LedgerError(f"Evidence identifier is already reserved in storage: {evidence_id}.") from exc
    destination = destination_dir / file_name
    temporary_path: Path | None = None
    try:
        digest = hashlib.sha256()
        total = 0
        with source_path.open("rb") as source, tempfile.NamedTemporaryFile(
            mode="wb", dir=destination_dir, prefix=".incoming-", delete=False
        ) as target:
            temporary_path = Path(target.name)
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                target.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary_path, destination)
        temporary_path = None
        relative_storage_path = destination.relative_to(base).as_posix()
        details = {
            "file_name": file_name,
            "storage_path": relative_storage_path,
            "sha256": digest.hexdigest(),
            "size_bytes": total,
            "description": description.strip(),
            "collected_at": collected_at or utc_now(),
            "source_name": file_name,
        }
        return _append_event(
            ledger_path,
            actor=actor,
            action="EVIDENCE_REGISTERED",
            case_id=case_id,
            evidence_id=evidence_id,
            details=details,
        )
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        try:
            destination_dir.rmdir()
        except OSError:
            pass
        raise


def record_custody_event(
    ledger_path: Path,
    evidence_id: str,
    *,
    case_id: str,
    actor: str,
    custody_action: str,
    note: str = "",
    from_actor: str = "",
    to_actor: str = "",
    location: str = "",
    purpose: str = "",
) -> dict[str, Any]:
    validate_identifier(case_id, "case identifier")
    validate_identifier(evidence_id, "evidence identifier")
    if not actor or not actor.strip():
        raise LedgerError("Actor is required.")
    custody_action = custody_action.upper()
    if custody_action not in CUSTODY_ACTIONS:
        raise LedgerError(f"Unsupported custody action: {custody_action}.")
    if custody_action == "TRANSFER" and not to_actor.strip():
        raise LedgerError("A transfer event requires --to.")
    details = {
        "custody_action": custody_action,
        "note": note.strip(),
        "from_actor": from_actor.strip(),
        "to_actor": to_actor.strip(),
        "location": location.strip(),
        "purpose": purpose.strip(),
    }
    return _append_event(
        ledger_path,
        actor=actor,
        action="CUSTODY_RECORDED",
        case_id=case_id,
        evidence_id=evidence_id,
        details=details,
    )


def evidence_records(ledger_path: Path) -> list[dict[str, Any]]:
    events = read_events(ledger_path)
    registered = _validate_event_chain(events)
    records = []
    for evidence_id, event in registered.items():
        records.append({
            "evidence_id": evidence_id,
            "case_id": event["case_id"],
            "registered_at": event["timestamp"],
            "registered_by": event["actor"],
            **event["details"],
        })
    return records


def evidence_history(ledger_path: Path, evidence_id: str) -> list[dict[str, Any]]:
    validate_identifier(evidence_id, "evidence identifier")
    events = read_events(ledger_path)
    _validate_event_chain(events)
    matches = [event for event in events if event["evidence_id"] == evidence_id]
    if not matches or matches[0]["action"] != "EVIDENCE_REGISTERED":
        raise LedgerError(f"Unknown evidence identifier: {evidence_id}.")
    return matches


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exact",
        description="Register digital evidence, record custody events and verify integrity.",
        epilog="Hashes detect changes; they do not replace signatures, trusted timestamps or approved forensic procedures.",
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        default=Path(os.environ.get("EXACT_LEDGER_PATH", ".exact/ledger.jsonl")),
        help="JSON Lines ledger path (default: .exact/ledger.jsonl or EXACT_LEDGER_PATH).",
    )
    parser.add_argument("--version", action="version", version=f"EXACT {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="Create the ledger if it does not exist.")

    add = commands.add_parser("add", help="Copy and register a digital evidence file.")
    add.add_argument("file", type=Path, help="Source file to preserve.")
    add.add_argument("--case", required=True, dest="case_id", help="Case identifier (1-64 safe characters).")
    add.add_argument("--actor", required=True, help="Person performing registration.")
    add.add_argument("--evidence-id", help="Optional unique evidence identifier; generated when omitted.")
    add.add_argument("--description", default="", help="Short description of the item.")
    add.add_argument("--collected-at", help="Collection time in ISO 8601 format, including timezone.")
    add.add_argument("--evidence-store", type=Path, help="Managed evidence directory (must be inside the ledger directory).")

    record = commands.add_parser("record", help="Append a custody event for registered evidence.")
    record.add_argument("evidence_id", help="Registered evidence identifier.")
    record.add_argument("--case", required=True, dest="case_id", help="Case identifier associated with the evidence.")
    record.add_argument("--actor", required=True, help="Person performing this action.")
    record.add_argument("--action", required=True, choices=sorted(CUSTODY_ACTIONS), help="Custody action.")
    record.add_argument("--from", dest="from_actor", default="", help="Previous custodian for a transfer.")
    record.add_argument("--to", dest="to_actor", default="", help="Receiving custodian; required for TRANSFER.")
    record.add_argument("--location", default="", help="Location associated with the event.")
    record.add_argument("--purpose", default="", help="Purpose of access or handling.")
    record.add_argument("--note", default="", help="Additional factual note.")

    commands.add_parser("list", help="List registered evidence records.")
    show = commands.add_parser("show", help="Show the registration and custody history for evidence.")
    show.add_argument("evidence_id", help="Registered evidence identifier.")
    commands.add_parser("verify", help="Verify the full hash chain and stored evidence files.")
    return parser


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def run(args: argparse.Namespace) -> int:
    ledger = args.ledger.expanduser()
    if args.command == "init":
        created = initialize_ledger(ledger)
        print(f"Ledger {'created' if created else 'already exists'}: {ledger}")
    elif args.command == "add":
        initialize_ledger(ledger)
        event = register_evidence(
            ledger,
            args.file,
            case_id=args.case_id,
            actor=args.actor,
            evidence_id=args.evidence_id,
            description=args.description,
            collected_at=args.collected_at,
            evidence_store=args.evidence_store,
        )
        print(f"Registered evidence {event['evidence_id']} (sequence {event['sequence']}).")
        print(f"SHA-256: {event['details']['sha256']}")
        print(f"Stored at: {event['details']['storage_path']}")
    elif args.command == "record":
        event = record_custody_event(
            ledger,
            args.evidence_id,
            case_id=args.case_id,
            actor=args.actor,
            custody_action=args.action,
            note=args.note,
            from_actor=args.from_actor,
            to_actor=args.to_actor,
            location=args.location,
            purpose=args.purpose,
        )
        print(f"Recorded {event['details']['custody_action']} for {event['evidence_id']} (sequence {event['sequence']}).")
        print(f"Event hash: {event['event_hash']}")
    elif args.command == "list":
        _print_json(evidence_records(ledger))
    elif args.command == "show":
        _print_json(evidence_history(ledger, args.evidence_id))
    elif args.command == "verify":
        result = verify_ledger(ledger)
        print(f"VERIFIED: {result['events']} ledger events; {result['evidence_items']} evidence files.")
    else:
        raise LedgerError(f"Unknown command: {args.command}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (LedgerError, OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
