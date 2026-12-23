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
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

__version__ = "1.1.0"
SCHEMA_VERSION = 2

GENESIS_HASH = "0" * 64
CHUNK_SIZE = 1024 * 1024
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CUSTODY_ACTIONS = {"TRANSFER", "ACCESS", "ANALYZE", "SEAL", "RELEASE", "RETURN", "DISPOSE"}


class LedgerError(Exception):
    """Base error for ledger and evidence operations."""


class IntegrityError(LedgerError):
    """Raised when a ledger or stored evidence item fails verification."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(value: dict[str, Any]) -> bytes:
    """Serialize event data deterministically using strict JSON numbers."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _event_hash(event: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(canonical_json(unsigned)).hexdigest()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _ID_PATTERN.fullmatch(value):
        raise LedgerError(
            f"Invalid {label}. Use 1-64 letters, digits, dots, underscores or hyphens; "
            "the first character must be a letter or digit."
        )
    return value


def validate_text(
    value: str,
    label: str,
    *,
    max_length: int = 2000,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise LedgerError(f"{label} must be text.")
    if not allow_empty and not value.strip():
        raise LedgerError(f"{label} is required.")
    if len(value) > max_length:
        raise LedgerError(f"{label} must be {max_length} characters or fewer.")
    if any(ord(char) < 32 and char not in "\t" for char in value) or "\x7f" in value:
        raise LedgerError(f"{label} contains unsupported control characters.")
    return value.strip()


def _validate_timestamp(value: str, label: str, error_type: type[LedgerError]) -> None:
    if not isinstance(value, str) or not value:
        raise error_type(f"{label} must be an ISO 8601 timestamp with a timezone.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise error_type(f"{label} must be a valid ISO 8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise error_type(f"{label} must include a timezone, such as Z or +05:30.")


def _validate_event_text(
    value: Any,
    label: str,
    *,
    max_length: int,
    allow_empty: bool,
    legacy_schema: bool,
) -> str:
    if legacy_schema:
        if not isinstance(value, str) or (not allow_empty and not value.strip()):
            raise IntegrityError(f"Invalid {label} in a legacy ledger event.")
        return value.strip()
    return validate_text(value, label, max_length=max_length, allow_empty=allow_empty)



def _ensure_private_directory(path: Path, mode: int = 0o700) -> None:
    """Create missing directories with restrictive permissions without changing existing parents."""
    path = path.expanduser()
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    if current.exists() and not current.is_dir():
        raise LedgerError(f"Storage path is not a directory: {current}")
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=mode)
        except FileExistsError:
            if not directory.is_dir():
                raise LedgerError(f"Storage path is not a directory: {directory}")
        else:
            if os.name == "posix":
                os.chmod(directory, mode)
    if path.exists() and not path.is_dir():
        raise LedgerError(f"Storage path is not a directory: {path}")

def _ledger_base(ledger_path: Path) -> Path:
    return ledger_path.expanduser().resolve().parent


def _acquire_lock(lock_path: Path, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while True:
        try:
            descriptor = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(descriptor, f"pid={os.getpid()} time={utc_now()}\n".encode("ascii"))
            except OSError:
                os.close(descriptor)
                lock_path.unlink(missing_ok=True)
                raise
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
    ledger_path = ledger_path.expanduser().resolve()
    _ensure_private_directory(ledger_path.parent)
    with _ledger_lock(ledger_path):
        if ledger_path.exists():
            if not ledger_path.is_file():
                raise LedgerError(f"Ledger path is not a regular file: {ledger_path}")
            os.chmod(ledger_path, 0o600)
            return False
        with ledger_path.open("x", encoding="utf-8", newline="\n") as handle:
            os.chmod(ledger_path, 0o600)
            handle.flush()
            os.fsync(handle.fileno())
        return True


def _read_events_unlocked(ledger_path: Path) -> list[dict[str, Any]]:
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
                event = json.loads(raw_line, object_pairs_hook=_unique_json_object)
            except (json.JSONDecodeError, ValueError) as exc:
                message = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
                raise IntegrityError(f"Invalid JSON at ledger line {line_number}: {message}.") from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"Ledger line {line_number} is not a JSON object.")
            events.append(event)
    return events


def read_events(ledger_path: Path) -> list[dict[str, Any]]:
    """Read a consistent ledger snapshot while excluding concurrent appends."""
    ledger_path = ledger_path.expanduser().resolve()
    if not ledger_path.parent.exists():
        return []
    with _ledger_lock(ledger_path):
        return _read_events_unlocked(ledger_path)


def _validate_event_chain(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    previous_hash = GENESIS_HASH
    registered: dict[str, dict[str, Any]] = {}
    seen_event_ids: set[str] = set()

    for expected_sequence, event in enumerate(events, start=1):
        line = expected_sequence
        required = {
            "schema_version", "sequence", "event_id", "timestamp", "actor", "action",
            "case_id", "evidence_id", "details", "prev_hash", "event_hash",
        }
        missing = required - event.keys()
        if missing:
            raise IntegrityError(f"Ledger line {line} is missing fields: {', '.join(sorted(missing))}.")
        if (
            type(event["schema_version"]) is not int
            or event["schema_version"] not in {1, SCHEMA_VERSION}
        ):
            raise IntegrityError(f"Unsupported schema version at ledger line {line}.")
        schema_version = event["schema_version"]
        legacy_schema = schema_version == 1
        if type(event["sequence"]) is not int or event["sequence"] != expected_sequence:
            raise IntegrityError(f"Invalid sequence at ledger line {line}: expected {expected_sequence}.")
        if not isinstance(event["prev_hash"], str) or not re.fullmatch(r"[0-9a-f]{64}", event["prev_hash"]):
            raise IntegrityError(f"Invalid previous-event hash at ledger line {line}.")
        if event["prev_hash"] != previous_hash:
            raise IntegrityError(f"Hash-chain link mismatch at ledger line {line}.")

        try:
            validate_identifier(event["case_id"], "case identifier")
            validate_identifier(event["evidence_id"], "evidence identifier")
            _validate_event_text(
                event["actor"], "actor", max_length=200, allow_empty=False, legacy_schema=legacy_schema
            )
            event_id = str(uuid.UUID(event["event_id"]))
            _validate_timestamp(event["timestamp"], f"Timestamp at ledger line {line}", IntegrityError)
        except (LedgerError, ValueError, TypeError, AttributeError) as exc:
            raise IntegrityError(f"Invalid event metadata at ledger line {line}: {exc}") from exc

        if event_id in seen_event_ids:
            raise IntegrityError(f"Duplicate event identifier at ledger line {line}.")
        seen_event_ids.add(event_id)

        if not isinstance(event["details"], dict):
            raise IntegrityError(f"Event details must be an object at ledger line {line}.")
        if not isinstance(event["action"], str):
            raise IntegrityError(f"Invalid event action at ledger line {line}.")
        if not isinstance(event["event_hash"], str) or not re.fullmatch(r"[0-9a-f]{64}", event["event_hash"]):
            raise IntegrityError(f"Invalid event hash at ledger line {line}.")
        try:
            computed_hash = _event_hash(event)
        except (TypeError, ValueError) as exc:
            raise IntegrityError(f"Event contains a non-JSON value at ledger line {line}.") from exc
        if event["event_hash"] != computed_hash:
            raise IntegrityError(f"Event hash mismatch at ledger line {line}.")

        action = event["action"]
        evidence_id = event["evidence_id"]
        case_id = event["case_id"]
        details = event["details"]

        if action == "EVIDENCE_REGISTERED":
            if evidence_id in registered:
                raise IntegrityError(f"Duplicate evidence identifier '{evidence_id}' at ledger line {line}.")
            required_details = {"file_name", "storage_path", "sha256", "size_bytes", "description", "collected_at"}
            missing_details = required_details - details.keys()
            if missing_details:
                raise IntegrityError(
                    f"Evidence registration at ledger line {line} lacks: {', '.join(sorted(missing_details))}."
                )
            file_name = details["file_name"]
            storage_path = details["storage_path"]
            digest = details["sha256"]
            size_bytes = details["size_bytes"]
            try:
                _validate_event_text(
                    file_name, "evidence file name", max_length=255,
                    allow_empty=False, legacy_schema=legacy_schema
                )
                _validate_event_text(
                    storage_path, "evidence storage path", max_length=1024,
                    allow_empty=False, legacy_schema=legacy_schema
                )
                _validate_event_text(
                    details["description"], "evidence description", max_length=4000,
                    allow_empty=True, legacy_schema=legacy_schema
                )
                _validate_timestamp(
                    details["collected_at"],
                    f"Collection timestamp at ledger line {line}",
                    IntegrityError,
                )
            except (LedgerError, TypeError) as exc:
                raise IntegrityError(f"Invalid evidence metadata at ledger line {line}: {exc}") from exc
            if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
                raise IntegrityError(f"Invalid evidence file name at ledger line {line}.")
            storage_parts = PurePosixPath(storage_path).parts
            if (
                "\\" in storage_path
                or PurePosixPath(storage_path).is_absolute()
                or ".." in storage_parts
                or len(storage_parts) < 2
                or storage_parts[-2] != evidence_id
                or storage_parts[-1] != file_name
            ):
                raise IntegrityError(f"Unsafe or inconsistent evidence storage path at ledger line {line}.")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise IntegrityError(f"Invalid SHA-256 value at ledger line {line}.")
            if type(size_bytes) is not int or size_bytes < 0:
                raise IntegrityError(f"Invalid evidence size at ledger line {line}.")
            registered[evidence_id] = event
        elif action == "CUSTODY_RECORDED":
            if evidence_id not in registered:
                raise IntegrityError(
                    f"Custody event at ledger line {line} references unknown evidence '{evidence_id}'."
                )
            if registered[evidence_id]["case_id"] != case_id:
                raise IntegrityError(f"Case identifier mismatch at ledger line {line}.")
            custody_action = details.get("custody_action")
            if not isinstance(custody_action, str) or custody_action not in CUSTODY_ACTIONS:
                raise IntegrityError(f"Invalid custody action at ledger line {line}.")
            try:
                _validate_event_text(
                    details.get("note"), "custody note", max_length=4000,
                    allow_empty=True, legacy_schema=legacy_schema
                )
                previous_custodian = _validate_event_text(
                    details.get("from_actor"), "previous custodian", max_length=200,
                    allow_empty=True, legacy_schema=legacy_schema
                )
                recipient = _validate_event_text(
                    details.get("to_actor"), "receiving custodian", max_length=200,
                    allow_empty=True, legacy_schema=legacy_schema
                )
                _validate_event_text(
                    details.get("location"), "custody location", max_length=500,
                    allow_empty=True, legacy_schema=legacy_schema
                )
                _validate_event_text(
                    details.get("purpose"), "custody purpose", max_length=1000,
                    allow_empty=True, legacy_schema=legacy_schema
                )
            except LedgerError as exc:
                raise IntegrityError(f"Invalid custody metadata at ledger line {line}: {exc}") from exc
            if custody_action == "TRANSFER" and not recipient:
                raise IntegrityError(f"Transfer at ledger line {line} has no receiving custodian.")
            if custody_action == "TRANSFER" and schema_version >= 2 and not previous_custodian:
                raise IntegrityError(
                    f"Transfer at ledger line {line} must name the outgoing custodian."
                )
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
    if not isinstance(relative_path, str) or not relative_path:
        raise IntegrityError("Evidence storage path must be a non-empty relative path.")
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


def _verify_registered_evidence(
    ledger_path: Path,
    evidence_id: str,
    registration: dict[str, Any],
) -> None:
    """Confirm that the managed evidence copy still matches its registration."""
    details = registration["details"]
    evidence_path = _stored_file_path(ledger_path, details["storage_path"])
    if not evidence_path.is_file():
        raise IntegrityError(f"Stored evidence file is missing: {evidence_id} ({evidence_path}).")
    actual_hash, actual_size = _hash_file(evidence_path)
    if actual_hash != details["sha256"]:
        raise IntegrityError(f"Evidence hash mismatch: {evidence_id}.")
    if actual_size != details["size_bytes"]:
        raise IntegrityError(f"Evidence size mismatch: {evidence_id}.")


def verify_ledger(ledger_path: Path) -> dict[str, int]:
    """Verify the event chain and every registered evidence file."""
    ledger_path = ledger_path.expanduser().resolve()
    if not ledger_path.is_file():
        raise LedgerError(f"Ledger does not exist: {ledger_path}. Run 'exact init' first.")
    events = read_events(ledger_path)
    registered = _validate_event_chain(events)
    for evidence_id, registration in registered.items():
        _verify_registered_evidence(ledger_path, evidence_id, registration)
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
    ledger_path = ledger_path.expanduser().resolve()
    _ensure_private_directory(ledger_path.parent)
    with _ledger_lock(ledger_path):
        events = _read_events_unlocked(ledger_path)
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
            _verify_registered_evidence(ledger_path, evidence_id, registered[evidence_id])
        previous_hash = events[-1]["event_hash"] if events else GENESIS_HASH
        event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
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
            os.chmod(ledger_path, 0o600)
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
    ledger_path = ledger_path.expanduser().resolve()
    source_path = source_path.expanduser()
    _ensure_private_directory(ledger_path.parent)
    validate_identifier(case_id, "case identifier")
    actor = validate_text(actor, "actor", max_length=200)
    description = validate_text(description, "evidence description", max_length=4000, allow_empty=True)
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
    validate_text(source_path.name, "evidence file name", max_length=255)
    file_name = source_path.name
    if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
        raise LedgerError("Evidence file name must not contain path separators.")
    if collected_at is not None:
        _validate_timestamp(collected_at, "Collection time", LedgerError)
    _ensure_private_directory(store)
    destination_dir = store / evidence_id
    try:
        # Exclusive directory creation reserves this identifier across processes.
        destination_dir.mkdir(mode=0o700, exist_ok=False)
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
        validate_text(relative_storage_path, "evidence storage path", max_length=1024)
        if "\\" in relative_storage_path or ".." in PurePosixPath(relative_storage_path).parts:
            raise LedgerError("Evidence storage path contains an unsupported path component.")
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
    actor = validate_text(actor, "actor", max_length=200)
    note = validate_text(note, "custody note", max_length=4000, allow_empty=True)
    from_actor = validate_text(from_actor, "previous custodian", max_length=200, allow_empty=True)
    to_actor = validate_text(to_actor, "receiving custodian", max_length=200, allow_empty=True)
    location = validate_text(location, "custody location", max_length=500, allow_empty=True)
    purpose = validate_text(purpose, "custody purpose", max_length=1000, allow_empty=True)
    custody_action = validate_text(custody_action, "custody action", max_length=32).upper()
    if custody_action not in CUSTODY_ACTIONS:
        raise LedgerError(f"Unsupported custody action: {custody_action}.")
    if custody_action == "TRANSFER" and (not from_actor or not to_actor):
        raise LedgerError("A transfer event requires both --from and --to.")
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


def evidence_records(ledger_path: Path, *, case_id: str | None = None) -> list[dict[str, Any]]:
    """Return registered evidence, optionally limited to one case."""
    if case_id is not None:
        validate_identifier(case_id, "case identifier")
    events = read_events(ledger_path)
    registered = _validate_event_chain(events)
    records = []
    for evidence_id, event in registered.items():
        if case_id is not None and event["case_id"] != case_id:
            continue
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
    record.add_argument("--from", dest="from_actor", default="", help="Outgoing custodian; required for TRANSFER.")
    record.add_argument("--to", dest="to_actor", default="", help="Receiving custodian; required for TRANSFER.")
    record.add_argument("--location", default="", help="Location associated with the event.")
    record.add_argument("--purpose", default="", help="Purpose of access or handling.")
    record.add_argument("--note", default="", help="Additional factual note.")

    listing = commands.add_parser("list", help="List registered evidence records.")
    listing.add_argument("--case", dest="case_id", help="Show evidence registered to one case only.")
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
        _print_json(evidence_records(ledger, case_id=args.case_id))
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
