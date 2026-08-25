"""
Unit tests for the stateful sliding-window DetectionEngine.
"""

import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from models.detection_rule import DetectionRule, Detection, AlertSeverity, AlertCategory
from models.security_event import SecurityEvent
from core.detection_engine import DetectionEngine
from logger import get_logger


class TestDetectionEngine(unittest.TestCase):
    """Test suite for DetectionEngine."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_engine.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.engine = DetectionEngine(self.config, self.db, self.logger, load_default_rules=True)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_brute_force_sliding_window_threshold(self):
        """Verify SFTM-AUTH-001 triggers exactly when threshold of 5 failed auths is reached."""
        detections = []
        self.engine.register_callback(lambda d: detections.append(d))

        ip = "192.168.1.150"

        # Emit 4 failed auth events (below threshold of 5)
        for i in range(4):
            ev = SecurityEvent(
                event_type="access_login",
                source="access_logger",
                action="login",
                source_ip=ip,
                username="root",
                result="denied",
                status="auth_failed",
            )
            res = self.engine.evaluate(ev)
            auth_detections = [d for d in res if d.rule_id == "SFTM-AUTH-001"]
            self.assertEqual(len(auth_detections), 0)

        # Emit 5th failed auth event -> triggers SFTM-AUTH-001
        ev5 = SecurityEvent(
            event_type="access_login",
            source="access_logger",
            action="login",
            source_ip=ip,
            username="root",
            result="denied",
            status="auth_failed",
        )
        res5 = self.engine.evaluate(ev5)
        auth_detections5 = [d for d in res5 if d.rule_id == "SFTM-AUTH-001"]
        self.assertEqual(len(auth_detections5), 1)

        det = auth_detections5[0]
        self.assertEqual(det.rule_id, "SFTM-AUTH-001")
        self.assertEqual(det.mitre_technique, "T1110.001")
        self.assertEqual(len(det.evidence.event_ids), 5)
        self.assertIn(ip, det.evidence.source_ips)

        # Check stored in database
        db_dets = self.db.get_recent_detections(rule_id="SFTM-AUTH-001")
        self.assertEqual(len(db_dets), 1)
        self.assertEqual(db_dets[0]["rule_id"], "SFTM-AUTH-001")

    def test_restricted_path_detection(self):
        """Verify SFTM-PATH-001 triggers immediately upon sensitive file access."""
        ev = SecurityEvent(
            event_type="file_accessed",
            source="filesystem",
            action="read",
            username="attacker",
            filepath="/etc/shadow",
            filename="shadow",
        )
        results = self.engine.evaluate(ev)
        path_dets = [d for d in results if d.rule_id == "SFTM-PATH-001"]
        self.assertEqual(len(path_dets), 1)

        det = path_dets[0]
        self.assertEqual(det.severity, "critical")
        self.assertEqual(det.mitre_technique, "T1083")
        self.assertEqual(det.mitre_tactic, "Discovery")
        self.assertIn("/etc/shadow", det.evidence.filepaths)

    def test_integrity_tampering_detection(self):
        """Verify SFTM-INT-001 triggers on hash verification failure."""
        ev = SecurityEvent(
            event_type="integrity_check",
            source="integrity_checker",
            action="verify",
            filename="kernel.dll",
            filepath="/system/kernel.dll",
            result="failure",
            status="tampered",
            metadata={"error": "Hash mismatch: expected aaaa, got bbbb"},
        )
        results = self.engine.evaluate(ev)
        int_dets = [d for d in results if d.rule_id == "SFTM-INT-001"]
        self.assertEqual(len(int_dets), 1)

        det = int_dets[0]
        self.assertEqual(det.severity, "critical")
        self.assertEqual(det.mitre_technique, "T1565.001")
        self.assertEqual(det.mitre_tactic, "Impact")

    def test_threat_intel_tool_execution(self):
        """Verify SFTM-INTEL-001 triggers on suspicious hack tool filename."""
        ev = SecurityEvent(
            event_type="file_created",
            source="filesystem",
            action="create",
            username="intruder",
            filename="mimikatz.exe",
            filepath="/tmp/mimikatz.exe",
            process_name="powershell.exe",
        )
        results = self.engine.evaluate(ev)
        intel_dets = [d for d in results if d.rule_id == "SFTM-INTEL-001"]
        self.assertEqual(len(intel_dets), 1)

        det = intel_dets[0]
        self.assertEqual(det.mitre_technique, "T1059")
        self.assertGreaterEqual(det.risk_score, 80)

    def test_exfiltration_multi_event_aggregation(self):
        """Verify SFTM-EXFIL-001 aggregates file counts and bytes for a user."""
        user = "exfil_user"
        for i in range(5):
            ev = SecurityEvent(
                event_type="file_transfer",
                source="filesystem",
                action="upload",
                username=user,
                filename=f"confidential_part_{i}.dat",
                filepath=f"/data/confidential_part_{i}.dat",
                file_size=12 * 1024 * 1024,  # 12MB each = 60MB total
                destination_ip="198.51.100.23",
            )
            res = self.engine.evaluate(ev)

        # Check detection was triggered
        exfil_dets = self.db.get_recent_detections(rule_id="SFTM-EXFIL-001")
        self.assertGreaterEqual(len(exfil_dets), 1)
        det = exfil_dets[0]
        self.assertEqual(det["mitre_technique"], "T1048.003")
        self.assertEqual(det["mitre_tactic"], "Exfiltration")
        self.assertGreaterEqual(det["evidence"]["total_bytes"], 50 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
