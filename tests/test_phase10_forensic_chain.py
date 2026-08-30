"""
Phase 10 Test Suite: Tamper-Evident Forensic Logging & Event Integrity.
Validates:
- Deterministic canonical JSON serialization and SHA-256 hash chaining
- Detection of event content modification
- Detection of event deletion
- Detection of previous hash tampering
- Detection of event reordering
- Forensic Evidence Dossier export for incident investigation
"""

import copy
import unittest
from datetime import datetime, timezone
from models.security_event import SecurityEvent
from core.audit_chain import ForensicAuditChain


class TestPhase10ForensicAuditChain(unittest.TestCase):
    """Test suite for Phase 10 Tamper-Evident Forensic Audit Logging."""

    def setUp(self):
        self.chain = ForensicAuditChain()

    def _generate_test_events(self, count: int = 5):
        events = []
        for i in range(count):
            e = SecurityEvent(
                timestamp=f"2026-08-30T10:0{i}:00+00:00",
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="analyst_1",
                filename=f"doc_{i}.pdf",
                file_size=1024 * (i + 1),
            )
            self.chain.append_event(e)
            events.append(e)
        return events

    def test_valid_evidence_chain_passes_verification(self):
        """Test valid un-tampered sequence passes verification with 100% integrity."""
        events = self._generate_test_events(5)
        report = self.chain.verify_evidence_chain(events)

        self.assertTrue(report.is_valid)
        self.assertEqual(report.total_events_verified, 5)
        self.assertIsNone(report.first_invalid_index)
        self.assertIsNone(report.error_reason)

    def test_tampering_event_payload_fails_verification(self):
        """Test modifying an event payload (e.g. changing filename) breaks verification."""
        events = self._generate_test_events(4)

        # Adversary modifies payload of event 2 in database
        events[2].filename = "tampered_trojan.exe"

        report = self.chain.verify_evidence_chain(events)
        self.assertFalse(report.is_valid)
        self.assertEqual(report.first_invalid_index, 2)
        self.assertIn("Tampered event payload", report.error_reason)

    def test_tampering_event_deletion_fails_verification(self):
        """Test deleting an event from the audit trail breaks previous hash continuity."""
        events = self._generate_test_events(5)

        # Adversary deletes event 2 to hide evidence
        tampered_events = [events[0], events[1], events[3], events[4]]

        report = self.chain.verify_evidence_chain(tampered_events)
        self.assertFalse(report.is_valid)
        self.assertEqual(report.first_invalid_index, 2)
        self.assertIn("Broken chain link", report.error_reason)

    def test_tampering_event_reordering_fails_verification(self):
        """Test swapping event order breaks the cryptographic hash sequence."""
        events = self._generate_test_events(4)

        # Adversary swaps event 1 and event 2
        reordered = [events[0], events[2], events[1], events[3]]

        report = self.chain.verify_evidence_chain(reordered)
        self.assertFalse(report.is_valid)
        self.assertEqual(report.first_invalid_index, 1)

    def test_evidence_export_dossier(self):
        """Test evidence export dossier generation for incident reports."""
        events = self._generate_test_events(3)
        dossier = self.chain.export_evidence_dossier("INC-2026-001", events)

        self.assertEqual(dossier["incident_id"], "INC-2026-001")
        self.assertEqual(dossier["verification_status"], "VALID")
        self.assertEqual(dossier["events_verified_count"], 3)
        self.assertIsNotNone(dossier["first_event_hash"])
        self.assertIsNotNone(dossier["last_event_hash"])


if __name__ == "__main__":
    unittest.main()
