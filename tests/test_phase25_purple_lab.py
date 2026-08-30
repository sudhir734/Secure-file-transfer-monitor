"""
Phase 25 Test Suite: Final Purple-Team Demonstration Environment & Defense Lifecycle.
Validates:
- Complete 10-step end-to-end Purple Team Demonstration lifecycle.
- Telemetry Ingestion -> MITRE Detection -> Behavioral Incident Correlation.
- SOC Threat Hunting Timeline Investigation and Forensic Cryptographic Hash Chain proof.
- Empirical Purple Team Detection Validation Matrix and Gap Analysis.
"""

import os
import tempfile
import unittest

from config import Config
from core.purple_lab_environment import PurpleTeamLabEnvironment, PurpleLabReport
from database import Database


class TestPhase25PurpleLabEnvironment(unittest.TestCase):
    """Test suite for Phase 25 Purple-Team Lab Demonstration Environment."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase25_")
        self.db_path = os.path.join(self.temp_dir.name, "purple_lab.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()
        self.db = Database(self.db_path)
        self.env = PurpleTeamLabEnvironment(config=self.config, db=self.db)

    def tearDown(self):
        if hasattr(self.env, "logger") and hasattr(self.env.logger, "logger"):
            for h in list(self.env.logger.logger.handlers):
                try:
                    h.close()
                    self.env.logger.logger.removeHandler(h)
                except Exception:
                    pass
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_purple_team_full_lifecycle_execution(self):
        """Test full 10-step security defense lifecycle executes with 100% pass rate."""
        report = self.env.run_full_lifecycle(verbose=False)

        self.assertIsInstance(report, PurpleLabReport)
        self.assertEqual(report.total_steps_executed, 10)
        self.assertEqual(report.steps_passed, 10)
        self.assertGreater(report.telemetry_events_count, 0)
        self.assertGreater(report.detections_count, 0)
        self.assertTrue(report.forensic_chain_valid)
        self.assertEqual(report.detection_coverage_pct, 100.0)
        self.assertEqual(len(report.gaps), 0)

        report_dict = report.to_dict()
        self.assertIn("timestamp", report_dict)
        self.assertIn("narrative_summary", report_dict)
        self.assertEqual(report_dict["detection_coverage_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
