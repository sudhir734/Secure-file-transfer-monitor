"""
Unit tests for Incident and MITRE report generation.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from logger import get_logger
from models.incident import Incident, TimelineEntry
from models.detection_rule import Evidence
from report_generator import ReportGenerator


class TestIncidentReporting(unittest.TestCase):
    """Test suite for forensic report generation."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_rep.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.generator = ReportGenerator(self.config, self.db, self.logger)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_incident_markdown_and_json_generation(self):
        """Verify report generator produces valid markdown and json forensic dossiers."""
        evidence = Evidence(
            event_ids=["ev-101", "ev-102"],
            filenames=["database_backup.sql", "staged_exfil.zip"],
            total_bytes=100000000,
            usernames=["compromised_dev"],
            hashes=["a1b2c3d4e5f67890"],
        )
        incident = Incident(
            incident_id="INC-TEST001",
            title="Unauthorized Staging and Data Exfiltration",
            severity="critical",
            status="open",
            risk_score=95,
            primary_user="compromised_dev",
            primary_source_ip="192.168.1.55",
            primary_destination_ip="203.0.113.99",
            detection_rules=["SFTM-PATH-001", "SFTM-EXFIL-001"],
            mitre_tactics=["Discovery", "Exfiltration"],
            mitre_techniques=["T1083", "T1048.003"],
            evidence=evidence,
            timeline=[
                TimelineEntry(timestamp="2026-08-25T01:58:00+00:00", stage_name="Authentication", description="Login success"),
                TimelineEntry(timestamp="2026-08-25T02:08:00+00:00", stage_name="Exfiltration", description="Upload to external IP"),
            ],
            analyst_notes="Attributed to external IP via credential spray.",
            conclusion="Immediate host containment recommended.",
        )
        self.db.add_incident(incident)

        # 1. Markdown generation
        md_path = self.generator.generate_incident_report("INC-TEST001", output_format="markdown")
        self.assertTrue(os.path.exists(md_path))
        with open(md_path, "r", encoding="utf-8") as f:
            md_content = f.read()
            self.assertIn("INC-TEST001", md_content)
            self.assertIn("compromised_dev", md_content)
            self.assertIn("T1048.003", md_content)
            self.assertIn("Authentication", md_content)

        # 2. JSON generation
        json_path = self.generator.generate_incident_report("INC-TEST001", output_format="json")
        self.assertTrue(os.path.exists(json_path))
        with open(json_path, "r", encoding="utf-8") as f:
            json_data = json.load(f)
            self.assertEqual(json_data["incident_id"], "INC-TEST001")
            self.assertEqual(json_data["risk_score"], 95)
            self.assertEqual(len(json_data["timeline"]), 2)

    def test_mitre_report_generation(self):
        """Verify MITRE coverage report generation."""
        report_file = self.generator.generate_mitre_report()
        self.assertTrue(os.path.exists(report_file))
        with open(report_file, "r", encoding="utf-8") as f:
            content = f.read()
            self.assertIn("SFTM MITRE ATT&CK Coverage & Gap Report", content)
            self.assertIn("Discovery", content)


if __name__ == "__main__":
    unittest.main()
