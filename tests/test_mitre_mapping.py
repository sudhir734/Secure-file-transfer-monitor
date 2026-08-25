"""
Unit tests for MITRE ATT&CK mapping and database coverage metrics.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from models.detection_rule import Detection, Evidence
from core.detection_engine import DetectionEngine
from logger import get_logger


class TestMitreMapping(unittest.TestCase):
    """Test suite for MITRE ATT&CK mapping and coverage aggregation."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_mitre.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_mitre_coverage_summary_aggregation(self):
        """Verify get_mitre_coverage_summary returns accurate tactic and technique counts."""
        # Insert diverse detections across tactics
        detections_to_add = [
            Detection(rule_id="SFTM-EXFIL-001", rule_name="Exfil", mitre_tactic="Exfiltration", mitre_technique="T1048.003"),
            Detection(rule_id="SFTM-EXFIL-001", rule_name="Exfil", mitre_tactic="Exfiltration", mitre_technique="T1048.003"),
            Detection(rule_id="SFTM-PATH-001", rule_name="Path", mitre_tactic="Discovery", mitre_technique="T1083"),
            Detection(rule_id="SFTM-AUTH-001", rule_name="Auth", mitre_tactic="Credential Access", mitre_technique="T1110.001"),
            Detection(rule_id="SFTM-INT-001", rule_name="Tamper", mitre_tactic="Impact", mitre_technique="T1565.001"),
        ]

        for d in detections_to_add:
            self.db.add_detection(d)

        summary = self.db.get_mitre_coverage_summary()

        self.assertEqual(summary["total_detections"], 5)
        self.assertEqual(summary["tactics"]["Exfiltration"], 2)
        self.assertEqual(summary["tactics"]["Discovery"], 1)
        self.assertEqual(summary["tactics"]["Credential Access"], 1)
        self.assertEqual(summary["tactics"]["Impact"], 1)

        techniques_map = {t["technique"]: t["count"] for t in summary["techniques"]}
        self.assertEqual(techniques_map["T1048.003"], 2)
        self.assertEqual(techniques_map["T1083"], 1)
        self.assertEqual(techniques_map["T1110.001"], 1)
        self.assertEqual(techniques_map["T1565.001"], 1)


if __name__ == "__main__":
    unittest.main()
