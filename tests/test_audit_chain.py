"""
Unit tests for ForensicAuditChain cryptographic tamper detection.
"""

import unittest
from datetime import datetime, timezone
from models.security_event import SecurityEvent
from core.audit_chain import ForensicAuditChain


class TestForensicAuditChain(unittest.TestCase):
    """Test suite for cryptographic audit hash chaining."""

    def test_hash_chain_integrity_verification(self):
        """Test valid sequence of chained events passes verification."""
        chain = ForensicAuditChain()
        events = []

        for i in range(5):
            event = SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_transfer",
                source="SFTP",
                action="upload",
                username="analyst",
                filename=f"doc_{i}.pdf",
                file_size=1024 * (i + 1),
            )
            chain.append_event(event)
            events.append(event)

        # Verify initial chain passes
        is_valid, err = chain.verify_chain(events)
        self.assertTrue(is_valid)
        self.assertIsNone(err)

    def test_tamper_detection_flags_altered_payload(self):
        """Test modifying an event payload in the chain fails verification."""
        chain = ForensicAuditChain()
        events = []

        for i in range(4):
            event = SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_transfer",
                source="SFTP",
                action="upload",
                username="analyst",
                filename=f"doc_{i}.pdf",
                file_size=2048,
            )
            chain.append_event(event)
            events.append(event)

        # Adversary attempts to alter filename of event 2 in place
        events[2].filename = "altered_malicious_file.exe"

        is_valid, err = chain.verify_chain(events)
        self.assertFalse(is_valid)
        self.assertIn("Tampered event payload", err)


if __name__ == "__main__":
    unittest.main()
