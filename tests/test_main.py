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
        self.assertEqual(registered["schema_version"], 2)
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
            from_actor="Officer A",
            to_actor="Officer B",
            location="Evidence room",
        )
        self.assertEqual(transfer["sequence"], 2)
        self.assertEqual(verify_ledger(self.ledger), {"events": 2, "evidence_items": 1})
        self.assertEqual(len(evidence_history(self.ledger, "EV-001")), 2)
        self.assertEqual(evidence_records(self.ledger)[0]["case_id"], "CASE-001")


    def test_evidence_register_can_be_filtered_by_case(self) -> None:
        self._add_one()
        second_source = self.root / "other-case.txt"
        second_source.write_text("other case", encoding="utf-8")
        register_evidence(
            self.ledger,
            second_source,
            case_id="C2",
            actor="Officer B",
            evidence_id="E2",
        )
        self.assertEqual(len(evidence_records(self.ledger)), 2)
        self.assertEqual([row["evidence_id"] for row in evidence_records(self.ledger, case_id="C1")], ["E1"])
        self.assertEqual(evidence_records(self.ledger, case_id="NO-MATCH"), [])

    def test_ledger_edit_is_detected(self) -> None:
        self._add_one()
        rows = self.ledger.read_text(encoding="utf-8").splitlines()
        event = json.loads(rows[0])
        event["details"]["description"] = "changed"
        self.ledger.write_text(json.dumps(event) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "Event hash mismatch"):
            verify_ledger(self.ledger)


    def test_custody_event_is_blocked_when_managed_evidence_is_tampered(self) -> None:
        self._add_one()
        stored = self.root / ".exact" / "evidence" / "E1" / self.source.name
        stored.write_bytes(b"changed after registration")
        with self.assertRaisesRegex(IntegrityError, "Evidence hash mismatch"):
            record_custody_event(
                self.ledger,
                "E1",
                case_id="C1",
                actor="Officer A",
                custody_action="ACCESS",
                purpose="Examination",
            )
        self.assertEqual(len(read_events(self.ledger)), 1)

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

    def test_transfer_requires_both_custodians(self) -> None:
        self._add_one()
        with self.assertRaisesRegex(LedgerError, "both --from and --to"):
            record_custody_event(
                self.ledger, "E1", case_id="C1", actor="A", custody_action="TRANSFER"
            )
        with self.assertRaisesRegex(LedgerError, "both --from and --to"):
            record_custody_event(
                self.ledger,
                "E1",
                case_id="C1",
                actor="A",
                custody_action="TRANSFER",
                from_actor="Outgoing",
            )
        with self.assertRaisesRegex(LedgerError, "both --from and --to"):
            record_custody_event(
                self.ledger,
                "E1",
                case_id="C1",
                actor="A",
                custody_action="TRANSFER",
                to_actor="Incoming",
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


    def test_legacy_v1_transfer_without_outgoing_custodian_remains_readable(self) -> None:
        self._add_one()
        record_custody_event(
            self.ledger,
            "E1",
            case_id="C1",
            actor="A",
            custody_action="TRANSFER",
            from_actor="Outgoing",
            to_actor="Incoming",
        )

        def make_legacy(event) -> None:
            event["schema_version"] = 1
            event["details"]["from_actor"] = ""

        self._rewrite_event(1, make_legacy)
        self.assertEqual(verify_ledger(self.ledger), {"events": 2, "evidence_items": 1})

    def test_evidence_store_can_be_ledger_parent_directory(self) -> None:
        event = register_evidence(
            self.ledger,
            self.source,
            case_id="C-ROOT",
            actor="Officer",
            evidence_id="ROOT-EV",
            evidence_store=self.ledger.parent,
        )
        self.assertEqual(event["details"]["storage_path"], f"ROOT-EV/{self.source.name}")
        self.assertEqual(verify_ledger(self.ledger), {"events": 1, "evidence_items": 1})


    def test_original_filename_with_edge_spaces_is_preserved(self) -> None:
        if sys.platform == "win32":
            self.skipTest("Windows does not preserve trailing spaces in file names.")
        spaced_source = self.root / "  evidence file.txt  "
        spaced_source.write_bytes(b"preserve the exact source name")
        event = register_evidence(
            self.ledger,
            spaced_source,
            case_id="C-SPACES",
            actor="Officer",
            evidence_id="SPACED",
        )
        self.assertEqual(event["details"]["file_name"], spaced_source.name)
        stored = self.root / ".exact" / "evidence" / "SPACED" / spaced_source.name
        self.assertTrue(stored.is_file())
        self.assertEqual(verify_ledger(self.ledger), {"events": 1, "evidence_items": 1})

    def test_unsupported_filename_characters_are_rejected_before_copy(self) -> None:
        if sys.platform == "win32":
            self.skipTest("Windows does not allow the POSIX filename forms under test.")
        newline_source = self.root / "invalid\nname.txt"
        newline_source.write_bytes(b"invalid name")
        with self.assertRaisesRegex(LedgerError, "control characters"):
            register_evidence(
                self.ledger,
                newline_source,
                case_id="C-INVALID",
                actor="Officer",
                evidence_id="NEWLINE",
            )

        backslash_source = self.root / "invalid\\name.txt"
        backslash_source.write_bytes(b"invalid separator")
        with self.assertRaisesRegex(LedgerError, "path separators"):
            register_evidence(
                self.ledger,
                backslash_source,
                case_id="C-INVALID",
                actor="Officer",
                evidence_id="BACKSLASH",
            )

        self.assertEqual(verify_ledger(self.ledger), {"events": 0, "evidence_items": 0})
        self.assertFalse((self.root / ".exact" / "evidence").exists())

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


    def test_duplicate_json_object_keys_are_rejected(self) -> None:
        self._add_one()
        raw = self.ledger.read_text(encoding="utf-8")
        raw = raw.replace('"actor":"Officer A"', '"actor":"Officer A","actor":"Spoofed"', 1)
        self.ledger.write_text(raw, encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "duplicate JSON key"):
            read_events(self.ledger)


    def test_verify_requires_an_existing_ledger(self) -> None:
        missing = self.root / "not-created" / "ledger.jsonl"
        with self.assertRaisesRegex(LedgerError, "Run 'exact init' first"):
            verify_ledger(missing)

    def test_existing_parent_directory_permissions_are_not_changed(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX permission bits are not available on Windows.")
        import stat

        shared = self.root / "pre-existing-shared-folder"
        shared.mkdir()
        shared.chmod(0o755)
        initialize_ledger(shared / "ledger.jsonl")
        self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)

    def test_existing_custom_evidence_store_permissions_are_not_changed(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX permission bits are not available on Windows.")
        import stat

        custom_store = self.ledger.parent / "shared-store"
        custom_store.mkdir()
        custom_store.chmod(0o755)
        register_evidence(
            self.ledger,
            self.source,
            case_id="C-SHARED",
            actor="Officer",
            evidence_id="SHARED-EV",
            evidence_store=custom_store,
        )
        self.assertEqual(stat.S_IMODE(custom_store.stat().st_mode), 0o755)
        item_dir = custom_store / "SHARED-EV"
        self.assertEqual(stat.S_IMODE(item_dir.stat().st_mode), 0o700)
        self.assertEqual(verify_ledger(self.ledger), {"events": 1, "evidence_items": 1})

    def test_ledger_and_evidence_permissions_are_restrictive_on_posix(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX permission bits are not available on Windows.")
        import stat

        self.assertEqual(stat.S_IMODE(self.ledger.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.ledger.stat().st_mode), 0o600)
        self._add_one()
        evidence_dir = self.root / ".exact" / "evidence" / "E1"
        stored_file = evidence_dir / self.source.name
        self.assertEqual(stat.S_IMODE(evidence_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(stored_file.stat().st_mode), 0o600)

    def test_strict_json_rejects_non_finite_numbers(self) -> None:
        with self.assertRaises(ValueError):
            canonical_json({"invalid": float("nan")})

    def test_concurrent_registration_keeps_a_valid_sequence(self) -> None:
        source_files = []
        for index in range(8):
            path = self.root / f"sample-{index}.bin"
            path.write_bytes(f"payload-{index}".encode())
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
            "--from",
            "Operator",
            "--to",
            "Receiver",
        )
        self.assertEqual(transfer.returncode, 0, transfer.stderr)
        case_list = invoke("list", "--case", "CASE-CLI")
        self.assertEqual(case_list.returncode, 0, case_list.stderr)
        self.assertIn("CLI-EV-1", case_list.stdout)
        verify = invoke("verify")
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn("VERIFIED: 2 ledger events; 1 evidence files.", verify.stdout)


if __name__ == "__main__":
    unittest.main()
