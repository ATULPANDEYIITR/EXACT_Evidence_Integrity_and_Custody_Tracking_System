from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from main import (
    IntegrityError,
    LedgerError,
    _event_hash,
    canonical_json,
    evidence_history,
    evidence_records,
    initialize_ledger,
    read_events,
    record_custody_event,
    register_evidence,
    verify_ledger,
)


class LedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ledger = self.root / ".exact" / "ledger.jsonl"
        self.source = self.root / "sample evidence.txt"
        self.source.write_bytes(b"original evidence\x00bytes")
        self.assertTrue(initialize_ledger(self.ledger))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _rewrite_event(self, line_number: int, update) -> None:
        rows = self.ledger.read_text(encoding="utf-8").splitlines()
        event = json.loads(rows[line_number])
        update(event)
        event["event_hash"] = _event_hash(event)
        rows[line_number] = canonical_json(event).decode("utf-8")
        self.ledger.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def _add_one(self) -> None:
        register_evidence(self.ledger, self.source, case_id="C1", actor="Officer A", evidence_id="E1")

    def test_register_record_and_verify(self) -> None:
        registered = register_evidence(
            self.ledger,
            self.source,
            case_id="CASE-001",
            actor="Officer A",
            evidence_id="EV-001",
            description="Test item",
        )
        self.assertEqual(
            registered["details"]["sha256"],
            hashlib.sha256(self.source.read_bytes()).hexdigest(),
        )
        transfer = record_custody_event(
            self.ledger,
            "EV-001",
            case_id="CASE-001",
            actor="Officer A",
            custody_action="TRANSFER",
            to_actor="Officer B",
            location="Evidence room",
        )
        self.assertEqual(transfer["sequence"], 2)
        self.assertEqual(verify_ledger(self.ledger), {"events": 2, "evidence_items": 1})
        self.assertEqual(len(evidence_history(self.ledger, "EV-001")), 2)
        self.assertEqual(evidence_records(self.ledger)[0]["case_id"], "CASE-001")

    def test_ledger_edit_is_detected(self) -> None:
        self._add_one()
        rows = self.ledger.read_text(encoding="utf-8").splitlines()
        event = json.loads(rows[0])
        event["details"]["description"] = "changed"
        self.ledger.write_text(json.dumps(event) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "Event hash mismatch"):
            verify_ledger(self.ledger)

    def test_evidence_file_edit_is_detected(self) -> None:
        self._add_one()
        stored = self.root / ".exact" / "evidence" / "E1" / self.source.name
        stored.write_bytes(b"tampered")
        with self.assertRaisesRegex(IntegrityError, "Evidence hash mismatch"):
            verify_ledger(self.ledger)

    def test_cannot_record_unknown_evidence_or_wrong_case(self) -> None:
        with self.assertRaisesRegex(LedgerError, "Unknown evidence"):
            record_custody_event(
                self.ledger, "E1", case_id="C1", actor="A", custody_action="ACCESS"
            )
        self._add_one()
        with self.assertRaisesRegex(LedgerError, "does not match"):
            record_custody_event(
                self.ledger, "E1", case_id="C2", actor="A", custody_action="ACCESS"
            )

    def test_transfer_requires_receiving_custodian(self) -> None:
        self._add_one()
        with self.assertRaisesRegex(LedgerError, "requires --to"):
            record_custody_event(
                self.ledger, "E1", case_id="C1", actor="A", custody_action="TRANSFER"
            )

    def test_evidence_store_must_be_within_ledger_directory(self) -> None:
        with self.assertRaisesRegex(LedgerError, "inside the ledger directory"):
            register_evidence(
                self.ledger,
                self.source,
                case_id="C1",
                actor="A",
                evidence_id="E1",
                evidence_store=self.root.parent / "outside-store",
            )

    def test_collection_time_must_be_timezone_aware(self) -> None:
        with self.assertRaisesRegex(LedgerError, "include a timezone"):
            register_evidence(
                self.ledger,
                self.source,
                case_id="C1",
                actor="A",
                evidence_id="E1",
                collected_at="2026-12-23T10:30:00",
            )
        self.assertEqual(verify_ledger(self.ledger), {"events": 0, "evidence_items": 0})

    def test_duplicate_identifier_is_reserved_before_copy(self) -> None:
        storage = self.root / ".exact" / "evidence" / "E1"
        storage.mkdir(parents=True)
        with self.assertRaisesRegex(LedgerError, "already reserved"):
            register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
        self.assertFalse((storage / self.source.name).exists())

    def test_duplicate_evidence_id_is_rejected(self) -> None:
        self._add_one()
        with self.assertRaisesRegex(LedgerError, "already reserved"):
            register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")

    def test_empty_evidence_file_is_supported(self) -> None:
        empty_file = self.root / "empty.bin"
        empty_file.write_bytes(b"")
        event = register_evidence(
            self.ledger, empty_file, case_id="C1", actor="Officer A", evidence_id="EMPTY"
        )
        self.assertEqual(event["details"]["size_bytes"], 0)
        self.assertEqual(verify_ledger(self.ledger), {"events": 1, "evidence_items": 1})

    def test_recomputed_hash_does_not_hide_invalid_file_size(self) -> None:
        self._add_one()
        self._rewrite_event(0, lambda event: event["details"].update(size_bytes=True))
        with self.assertRaisesRegex(IntegrityError, "Invalid evidence size"):
            verify_ledger(self.ledger)

    def test_recomputed_hash_does_not_hide_storage_path_traversal(self) -> None:
        self._add_one()
        self._rewrite_event(
            0,
            lambda event: event["details"].update(
                storage_path="../outside/E1/sample evidence.txt"
            ),
        )
        with self.assertRaisesRegex(IntegrityError, "Unsafe or inconsistent"):
            verify_ledger(self.ledger)

    def test_duplicate_event_ids_are_rejected(self) -> None:
        self._add_one()
        record_custody_event(
            self.ledger, "E1", case_id="C1", actor="A", custody_action="ACCESS"
        )
        first_event_id = read_events(self.ledger)[0]["event_id"]
        self._rewrite_event(1, lambda event: event.update(event_id=first_event_id))
        with self.assertRaisesRegex(IntegrityError, "Duplicate event identifier"):
            verify_ledger(self.ledger)

    def test_non_string_custody_action_is_reported_as_integrity_error(self) -> None:
        self._add_one()
        record_custody_event(
            self.ledger, "E1", case_id="C1", actor="A", custody_action="ACCESS"
        )
        self._rewrite_event(
            1,
            lambda event: event["details"].update(custody_action=["ACCESS"]),
        )
        with self.assertRaisesRegex(IntegrityError, "Invalid custody action"):
            verify_ledger(self.ledger)

    def test_strict_json_rejects_non_finite_numbers(self) -> None:
        with self.assertRaises(ValueError):
            canonical_json({"invalid": float("nan")})

    def test_concurrent_registration_keeps_a_valid_sequence(self) -> None:
        source_files = []
        for index in range(8):
            path = self.root / f"sample-{index}.bin"
            path.write_bytes(f"payload-{index}".encode("utf-8"))
            source_files.append(path)

        def register(index: int):
            return register_evidence(
                self.ledger,
                source_files[index],
                case_id="C-CONCURRENT",
                actor=f"Operator {index}",
                evidence_id=f"EV-{index}",
            )

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(register, range(8)))

        self.assertEqual(len(results), 8)
        self.assertEqual(verify_ledger(self.ledger), {"events": 8, "evidence_items": 8})
        events = read_events(self.ledger)
        self.assertEqual([event["sequence"] for event in events], list(range(1, 9)))

    def test_cli_end_to_end(self) -> None:
        main_script = Path(__file__).resolve().parents[1] / "main.py"

        def invoke(*arguments: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(main_script), "--ledger", str(self.ledger), *arguments],
                check=False,
                capture_output=True,
                text=True,
            )

        init = invoke("init")
        self.assertEqual(init.returncode, 0, init.stderr)
        add = invoke(
            "add",
            str(self.source),
            "--case",
            "CASE-CLI",
            "--actor",
            "Operator",
            "--evidence-id",
            "CLI-EV-1",
        )
        self.assertEqual(add.returncode, 0, add.stderr)
        transfer = invoke(
            "record",
            "CLI-EV-1",
            "--case",
            "CASE-CLI",
            "--actor",
            "Operator",
            "--action",
            "TRANSFER",
            "--to",
            "Receiver",
        )
        self.assertEqual(transfer.returncode, 0, transfer.stderr)
        verify = invoke("verify")
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn("VERIFIED: 2 ledger events; 1 evidence files.", verify.stdout)


if __name__ == "__main__":
    unittest.main()
