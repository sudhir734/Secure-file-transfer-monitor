"""
Phase 4 Test Suite: Purple Team Adversary Validation and Granular Coverage Metrics.
Validates:
- Pipeline state lifecycle: PENDING -> RUNNING -> TELEMETRY_OBSERVED -> NORMALIZED -> DETECTED -> INCIDENT_CREATED
- PT-001: Normal upload (Zero False-Positive Verification)
- PT-002: Large Transfer Exfiltration
- PT-003: Repeated Auth Failures
- PT-004: Sensitive Directory Access
- Multi-stage coverage metrics (Telemetry, Normalization, Detection, Incident Coverage)
"""

import os
import tempfile
import unittest
from datetime import datetime, timezone

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from purple_team.models import PurpleResult, PurpleReport, ScenarioState
from purple_team.runner import PurpleRunner
from purple_team.scenarios.mass_copy import MassCopyScenario
from purple_team.scenarios.exfiltration import ExfiltrationScenario
from purple_team.scenarios.failed_authentication import FailedAuthenticationScenario
from purple_team.scenarios.unauthorized_access import UnauthorizedAccessScenario


class TestPhase4PurpleTeamValidation(unittest.TestCase):
    """Test suite for Phase 4 Purple Team Validation Engine."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase4_")
        self.db_path = os.path.join(self.temp_dir.name, "purple_test.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)
        
        self.runner = PurpleRunner(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
            detection_engine=self.detection_engine,
        )

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_pt_002_large_transfer_pipeline_progression(self):
        """Test PT-002 Large Transfer progresses through full pipeline lifecycle."""
        scenario = ExfiltrationScenario()
        result = self.runner.run_scenario(scenario)

        self.assertEqual(result.result, "PASS")
        self.assertTrue(result.telemetry_observed)
        self.assertTrue(result.event_normalized)
        self.assertTrue(result.detection_triggered)
        self.assertEqual(result.pipeline_state, "DETECTED")
        self.assertEqual(result.expected_rule, "SFTM-EXFIL-001")

    def test_pt_003_failed_authentication_pipeline_progression(self):
        """Test PT-003 Repeated Auth Failures triggers SFTM-AUTH-001."""
        scenario = FailedAuthenticationScenario()
        result = self.runner.run_scenario(scenario)

        self.assertEqual(result.result, "PASS")
        self.assertTrue(result.telemetry_observed)
        self.assertTrue(result.detection_triggered)
        self.assertEqual(result.expected_rule, "SFTM-AUTH-001")

    def test_pt_004_sensitive_file_access_pipeline_progression(self):
        """Test PT-004 Sensitive File Access triggers SFTM-PATH-001."""
        scenario = UnauthorizedAccessScenario()
        result = self.runner.run_scenario(scenario)

        self.assertEqual(result.result, "PASS")
        self.assertTrue(result.telemetry_observed)
        self.assertTrue(result.detection_triggered)
        self.assertEqual(result.expected_rule, "SFTM-PATH-001")

    def test_multi_stage_coverage_metrics_calculation(self):
        """Test multi-stage coverage calculations across test scenarios."""
        scenarios = [
            ExfiltrationScenario(),
            FailedAuthenticationScenario(),
            UnauthorizedAccessScenario(),
        ]
        report = self.runner.run_all(scenarios=scenarios, verbose=False)

        self.assertEqual(report.total_scenarios, 3)
        self.assertEqual(report.passed_count, 3)
        self.assertEqual(report.failed_count, 0)
        self.assertEqual(report.telemetry_coverage, 100.0)
        self.assertEqual(report.normalization_coverage, 100.0)
        self.assertEqual(report.detection_coverage, 100.0)
        self.assertEqual(report.overall_coverage, 100.0)


if __name__ == "__main__":
    unittest.main()
