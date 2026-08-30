import json
import os
import sys
import unittest
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from models.security_event import SecurityEvent, SecurityEventValidationError


class TestSecurityEvent(unittest.TestCase):
    """Test suite for SecurityEvent dataclass."""

    def test_default_creation(self):
        """Test default field initialization and sensible defaults."""
        event = SecurityEvent(
            event_type="file_created",
            source="filesystem",
            action="create",
        )
        self.assertTrue(uuid.UUID(event.event_id))  # Must be valid UUID
        self.assertIsNotNone(event.timestamp)
        self.assertEqual(event.event_type, "file_created")
        self.assertEqual(event.source, "filesystem")
        self.assertEqual(event.action, "create")
        self.assertEqual(event.protocol, "local")
        self.assertEqual(event.status, "detected")
        self.assertIsInstance(event.metadata, dict)
        self.assertTrue(event.validate())

    def test_event_id_uniqueness(self):
        """Verify each instantiated SecurityEvent gets a unique UUID."""
        event1 = SecurityEvent(event_type="test", source="test", action="test")
        event2 = SecurityEvent(event_type="test", source="test", action="test")
        self.assertNotEqual(event1.event_id, event2.event_id)

    def test_validation_success(self):
        """Test valid event passes validation."""
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_modified",
            source="filesystem",
            action="modify",
            protocol="LOCAL_FS",
            filename="test.txt",
            filepath="/tmp/test.txt",
            file_size=1024,
            process_pid=1234,
        )
        self.assertTrue(event.validate(strict=True))

    def test_validation_failures(self):
        """Test validation failure cases."""
        # Empty event_id
        event_bad_id = SecurityEvent(event_type="test", source="test", action="test")
        event_bad_id.event_id = ""
        with self.assertRaises(SecurityEventValidationError):
            event_bad_id.validate(strict=True)
        self.assertFalse(event_bad_id.validate(strict=False))

        # Negative file_size
        event_bad_size = SecurityEvent(
            event_type="test", source="test", action="test", file_size=-5
        )
        with self.assertRaises(SecurityEventValidationError):
            event_bad_size.validate(strict=True)

        # Negative process_pid
        event_bad_pid = SecurityEvent(
            event_type="test", source="test", action="test", process_pid=-1
        )
        with self.assertRaises(SecurityEventValidationError):
            event_bad_pid.validate(strict=True)

    def test_to_dict_and_from_dict(self):
        """Test dictionary serialization and deserialization."""
        event = SecurityEvent(
            event_id="test-id-123",
            timestamp="2026-08-22T04:00:00Z",
            event_type="file_deleted",
            source="filesystem",
            action="delete",
            username="analyst",
            source_ip="192.168.1.50",
            protocol="LOCAL_FS",
            filename="secret.doc",
            filepath="/docs/secret.doc",
            file_size=2048,
            result="success",
            metadata={"backup_available": True, "tag": "classified"},
        )
        d = event.to_dict()
        self.assertEqual(d["event_id"], "test-id-123")
        self.assertEqual(d["filename"], "secret.doc")
        self.assertEqual(d["metadata"]["tag"], "classified")

        reconstructed = SecurityEvent.from_dict(d)
        self.assertEqual(reconstructed.event_id, event.event_id)
        self.assertEqual(reconstructed.filename, event.filename)
        self.assertEqual(reconstructed.metadata, event.metadata)
        self.assertEqual(reconstructed.username, "analyst")

    def test_to_json_and_from_json(self):
        """Test JSON serialization and deserialization."""
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            event_type="access_login",
            source="access_logger",
            action="login",
            username="sec_admin",
            source_ip="10.0.0.5",
            protocol="SSH",
            metadata={"auth_method": "publickey", "attempt": 1},
        )
        json_str = event.to_json()
        self.assertIsInstance(json_str, str)
        parsed_json = json.loads(json_str)
        self.assertEqual(parsed_json["username"], "sec_admin")

        reconstructed = SecurityEvent.from_json(json_str)
        self.assertEqual(reconstructed.event_id, event.event_id)
        self.assertEqual(reconstructed.username, event.username)
        self.assertEqual(reconstructed.metadata["auth_method"], "publickey")

    def test_from_dict_with_extra_unmapped_keys(self):
        """Verify unmapped dictionary keys are safely absorbed into metadata."""
        raw = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "custom_scan",
            "source": "scanner",
            "action": "scan",
            "protocol": "local",
            "unknown_vendor_id": 9999,
            "custom_payload": "sample",
        }
        event = SecurityEvent.from_dict(raw)
        self.assertEqual(event.event_type, "custom_scan")
        self.assertEqual(event.metadata["unknown_vendor_id"], 9999)
        self.assertEqual(event.metadata["custom_payload"], "sample")


if __name__ == "__main__":
    unittest.main()
