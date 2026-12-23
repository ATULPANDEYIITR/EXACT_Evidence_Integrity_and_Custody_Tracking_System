from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from main import (
    IntegrityError,
    LedgerError,
    evidence_history,
    evidence_records,
    initialize_ledger,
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
        register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
        rows = self.ledger.read_text(encoding="utf-8").splitlines()
        event = json.loads(rows[0])
        event["details"]["description"] = "changed"
        self.ledger.write_text(json.dumps(event) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "Event hash mismatch"):
            verify_ledger(self.ledger)

    def test_evidence_file_edit_is_detected(self) -> None:
        register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
        stored = self.root / ".exact" / "evidence" / "E1" / self.source.name
        stored.write_bytes(b"tampered")
        with self.assertRaisesRegex(IntegrityError, "Evidence hash mismatch"):
            verify_ledger(self.ledger)

    def test_cannot_record_unknown_evidence_or_wrong_case(self) -> None:
        with self.assertRaisesRegex(LedgerError, "Unknown evidence"):
            record_custody_event(
                self.ledger, "E1", case_id="C1", actor="A", custody_action="ACCESS"
            )
        register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
        with self.assertRaisesRegex(LedgerError, "does not match"):
            record_custody_event(
                self.ledger, "E1", case_id="C2", actor="A", custody_action="ACCESS"
            )

    def test_transfer_requires_receiving_custodian(self) -> None:
        register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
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
        register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")
        with self.assertRaisesRegex(LedgerError, "already reserved"):
            register_evidence(self.ledger, self.source, case_id="C1", actor="A", evidence_id="E1")


if __name__ == "__main__":
    unittest.main()
