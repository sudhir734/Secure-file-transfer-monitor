"""
Integration tests for PurpleRunner and end-to-end detection validation.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from logger import get_logger
from purple_team.runner import PurpleRunner
from purple_team.scenarios.sensitive_file_access import SensitiveFileAccessScenario


class TestPurpleRunnerIntegration(unittest.TestCase):
    """Test suite for PurpleRunner execution and coverage analytics."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_runner.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.runner = PurpleRunner(self.config, self.db, self.logger)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_single_scenario_execution(self):
        """Test running a single scenario and recording result."""
        scenario = SensitiveFileAccessScenario()
        result = self.runner.run_scenario(scenario)

        self.assertEqual(result.scenario_id, "PURPLE-001")
        self.assertTrue(result.detected)
        self.assertEqual(result.mitre_technique, "T1083")
        self.assertEqual(result.result, "PASS")
        self.assertTrue(result.evidence_complete)

        # Check in DB
        history = self.db.get_purple_history(limit=5)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["scenario_id"], "PURPLE-001")
        self.assertEqual(history[0]["result"], "PASS")

    def test_full_purple_suite_run_and_coverage(self):
        """Execute all scenarios and verify 100% detection coverage."""
        report = self.runner.run_all(verbose=False)

        self.assertEqual(report.total_scenarios, 8)
        self.assertEqual(report.detected_count, 8)
        self.assertEqual(report.passed_count, 8)
        self.assertEqual(report.coverage_percentage, 100.0)

        # Verify database metrics
        metrics = self.db.get_detection_coverage_metrics()
        self.assertEqual(metrics["total_scenarios_tested"], 8)
        self.assertEqual(metrics["detected_scenarios"], 8)
        self.assertEqual(metrics["detection_coverage_percentage"], 100.0)


if __name__ == "__main__":
    unittest.main()
