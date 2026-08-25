"""
Unit tests for database security_events table insertion and querying.
"""

import os
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from database import Database
from models.security_event import SecurityEvent


class TestDatabaseSecurityEvents(unittest.TestCase):
    """Test suite for SQLite security_events integration in Database class."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_monitor.db")
        self.db = Database(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_schema_creation_and_indexes(self):
        """Verify security_events table and indexes are initialized correctly."""
        with self.db.connection() as conn:
            cursor = conn.execute("""
                SELECT name FROM sqlite_master WHERE type='table' AND name='security_events'
            """)
            self.assertIsNotNone(cursor.fetchone())

            cursor = conn.execute("""
                SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_security_events_%'
            """)
            indexes = [row[0] for row in cursor.fetchall()]
            self.assertIn("idx_security_events_timestamp", indexes)
            self.assertIn("idx_security_events_event_type", indexes)
            self.assertIn("idx_security_events_source", indexes)
            self.assertIn("idx_security_events_event_id", indexes)

    def test_add_and_retrieve_security_event(self):
        """Test inserting a SecurityEvent object and querying by ID and list."""
        event_id = str(uuid.uuid4())
        event = SecurityEvent(
            event_id=event_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_created",
            source="filesystem",
            action="create",
            username="security_analyst",
            filename="topsecret.docx",
            filepath="/vault/topsecret.docx",
            file_size=40960,
            protocol="LOCAL_FS",
            process_name="winword.exe",
            process_pid=4321,
            hash_after="deadbeef12345678",
            severity="high",
            metadata={"classification": "secret", "department": "R&D"},
        )

        row_id = self.db.add_security_event(event)
        self.assertGreater(row_id, 0)

        # Retrieve by event_id
        fetched = self.db.get_security_event_by_id(event_id)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["event_id"], event_id)
        self.assertEqual(fetched["filename"], "topsecret.docx")
        self.assertEqual(fetched["process_name"], "winword.exe")
        self.assertEqual(fetched["process_pid"], 4321)
        self.assertEqual(fetched["metadata"]["classification"], "secret")

    def test_get_security_events_filtering(self):
        """Test filtering events by event_type and source."""
        for i in range(5):
            self.db.add_security_event({
                "event_id": str(uuid.uuid4()),
                "timestamp": f"2026-08-22T04:00:0{i}Z",
                "event_type": "file_modified",
                "source": "filesystem",
                "action": "modify",
                "filename": f"file_{i}.txt",
            })
        for i in range(3):
            self.db.add_security_event({
                "event_id": str(uuid.uuid4()),
                "timestamp": f"2026-08-22T04:01:0{i}Z",
                "event_type": "access_login",
                "source": "access_logger",
                "action": "login",
                "username": f"user_{i}",
            })

        all_events = self.db.get_security_events(limit=20)
        self.assertEqual(len(all_events), 8)

        fs_events = self.db.get_security_events(source="filesystem")
        self.assertEqual(len(fs_events), 5)

        login_events = self.db.get_security_events(event_type="access_login")
        self.assertEqual(len(login_events), 3)

    def test_legacy_tables_remain_functional(self):
        """Ensure transfers and alerts tables continue functioning simultaneously."""
        t_id = self.db.add_transfer({
            "protocol": "SFTP",
            "filename": "backup.tar.gz",
            "username": "backup_user",
            "direction": "upload",
            "status": "completed",
        })
        self.assertGreater(t_id, 0)

        a_id = self.db.add_alert({
            "severity": "high",
            "category": "unauthorized_access",
            "message": "Access violation test",
        })
        self.assertGreater(a_id, 0)

        transfers = self.db.get_recent_transfers(limit=10)
        self.assertEqual(len(transfers), 1)
        self.assertEqual(transfers[0]["filename"], "backup.tar.gz")

        alerts = self.db.get_unacknowledged_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "unauthorized_access")


if __name__ == "__main__":
    unittest.main()
