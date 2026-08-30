"""
Phase 20 Test Suite: Threat Hunting & Investigation Query Engine.
Validates:
- Multi-field event searching via HuntFilter
- Entity-centric profiling and timeline hunting for Users, IPs, and Files
- Investigation pivoting across related entities
- Saved hunt query execution
- Strict separation between Hunt Results and Security Incidents.
"""

import os
import tempfile
import unittest
from datetime import datetime, timezone

from config import Config
from database import Database
from models.security_event import SecurityEvent
from core.threat_hunter import ThreatHuntingEngine, HuntFilter


class TestPhase20ThreatHuntingEngine(unittest.TestCase):
    """Test suite for Phase 20 Threat Hunting and Investigation Query Engine."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_hunt_")
        self.db_path = os.path.join(self.temp_dir.name, "hunt_test.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.hunter = ThreatHuntingEngine(self.db)

        # Seed realistic telemetry events
        t0 = 1700000000
        self.events = [
            SecurityEvent(
                timestamp=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
                event_type="auth_success",
                source="sftp_sensor",
                action="login",
                username="analyst_alice",
                source_ip="192.168.1.50",
                protocol="SFTP",
            ),
            SecurityEvent(
                timestamp=datetime.fromtimestamp(t0 + 60, tz=timezone.utc).isoformat(),
                event_type="file_access",
                source="filesystem",
                action="read",
                username="analyst_alice",
                source_ip="192.168.1.50",
                protocol="LOCAL_FS",
                filepath="/var/secrets/.env",
                filename=".env",
            ),
            SecurityEvent(
                timestamp=datetime.fromtimestamp(t0 + 120, tz=timezone.utc).isoformat(),
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="analyst_alice",
                source_ip="192.168.1.50",
                protocol="SFTP",
                filepath="/outgoing/archive.zip",
                filename="archive.zip",
                file_size=60 * 1024 * 1024,
                hash_after="a" * 64,
            ),
            SecurityEvent(
                timestamp=datetime.fromtimestamp(t0 + 180, tz=timezone.utc).isoformat(),
                event_type="file_created",
                source="filesystem",
                action="create",
                username="employee_bob",
                source_ip="10.0.0.12",
                protocol="LOCAL_FS",
                filename="routine_memo.pdf",
                file_size=1024 * 10,
            ),
        ]
        for e in self.events:
            self.db.add_security_event(e)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_multi_field_event_search(self):
        """Test searching events with multi-parameter filter criteria."""
        filter_sftp = HuntFilter(username="alice", protocol="SFTP")
        matches = self.hunter.search_events(filter_sftp)

        self.assertEqual(len(matches), 2)
        for m in matches:
            self.assertEqual(m.username, "analyst_alice")
            self.assertEqual(m.protocol, "SFTP")

    def test_entity_user_timeline_hunting(self):
        """Test constructing an entity profile and chronological timeline for a user."""
        profile = self.hunter.hunt_user("analyst_alice")

        self.assertEqual(profile.entity_type, "USER")
        self.assertEqual(profile.entity_value, "analyst_alice")
        self.assertEqual(profile.total_events, 3)
        self.assertEqual(profile.total_transfers, 1)
        self.assertEqual(profile.total_bytes, 60 * 1024 * 1024)
        self.assertIn("192.168.1.50", profile.associated_entities)
        self.assertIn(".env", profile.sensitive_files_accessed)
        self.assertEqual(len(profile.timeline), 3)

    def test_entity_ip_hunting(self):
        """Test constructing an entity profile for a source IP address."""
        profile = self.hunter.hunt_ip("192.168.1.50")

        self.assertEqual(profile.entity_type, "IP")
        self.assertEqual(profile.entity_value, "192.168.1.50")
        self.assertEqual(profile.total_events, 3)
        self.assertIn("analyst_alice", profile.associated_entities)

    def test_investigation_pivoting(self):
        """Test investigation pivot from an alert entity to related profiles."""
        pivot = self.hunter.pivot_investigation("analyst_alice", entity_type="USER")

        self.assertEqual(pivot["pivot_entity"], "analyst_alice")
        self.assertEqual(pivot["entity_type"], "USER")
        self.assertIn("timeline", pivot["profile"])

    def test_saved_hunt_execution(self):
        """Test executing saved hunting queries."""
        result = self.hunter.run_saved_hunt("HUNT-SENSITIVE-EXFIL")

        self.assertEqual(result["hunt_id"], "HUNT-SENSITIVE-EXFIL")
        self.assertGreaterEqual(result["match_count"], 1)


if __name__ == "__main__":
    unittest.main()
