"""
Unit tests for IncidentCorrelator and chronological attack timeline reconstruction.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from logger import get_logger
from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence
from core.incident_correlator import IncidentCorrelator


class TestIncidentCorrelator(unittest.TestCase):
    """Test suite for IncidentCorrelator."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_incident.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.correlator = IncidentCorrelator(self.config, self.db, self.logger)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_multi_stage_kill_chain_correlation(self):
        """Verify sequential events across discovery and exfiltration generate a correlated incident."""
        user = "suspect_user"
        ip = "198.51.100.22"

        # Stage 1: Auth
        ev1 = SecurityEvent(
            timestamp="2026-08-25T01:58:00+00:00",
            event_type="access_login",
            source="access_logger",
            action="login",
            username=user,
            source_ip=ip,
            status="authenticated",
        )
        self.correlator.process_event(ev1)

        # Stage 2: Sensitive Discovery (.env)
        ev2 = SecurityEvent(
            timestamp="2026-08-25T02:01:00+00:00",
            event_type="file_accessed",
            source="filesystem",
            action="read",
            username=user,
            source_ip=ip,
            filename=".env",
            filepath="/var/app/.env",
        )
        det2 = Detection(
            rule_id="SFTM-PATH-001",
            rule_name="Restricted File Access",
            severity="critical",
            mitre_tactic="Discovery",
            mitre_technique="T1083",
        )
        self.correlator.process_event(ev2, detection=det2)

        # Stage 3: Large File Upload / Exfiltration
        ev3 = SecurityEvent(
            timestamp="2026-08-25T02:08:00+00:00",
            event_type="file_transfer",
            source="filesystem",
            action="upload",
            username=user,
            source_ip=ip,
            destination_ip="203.0.113.5",
            filename="exfil.zip",
            filepath="/tmp/exfil.zip",
            file_size=50 * 1024 * 1024,
            hash_after="deadbeef12345678",
        )
        det3 = Detection(
            rule_id="SFTM-EXFIL-001",
            rule_name="High-Volume Data Exfiltration",
            severity="high",
            mitre_tactic="Exfiltration",
            mitre_technique="T1048.003",
        )
        incident = self.correlator.process_event(ev3, detection=det3)

        self.assertIsNotNone(incident)
        self.assertTrue(incident.incident_id.startswith("INC-"))
        self.assertEqual(incident.primary_user, user)
        self.assertEqual(len(incident.timeline), 3)

        # Verify chronological ordering of timeline
        self.assertEqual(incident.timeline[0].stage_name, "Initial Authentication")
        self.assertEqual(incident.timeline[1].stage_name, "Discovery Stage")
        self.assertEqual(incident.timeline[2].stage_name, "Exfiltration Stage")

        # Verify database recording
        db_incidents = self.db.get_incidents()
        self.assertEqual(len(db_incidents), 1)
        self.assertEqual(db_incidents[0]["incident_id"], incident.incident_id)
        self.assertEqual(len(db_incidents[0]["timeline"]), 3)


if __name__ == "__main__":
    unittest.main()
