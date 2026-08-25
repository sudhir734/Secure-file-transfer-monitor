"""
Unit tests for individual Purple Team adversary emulation scenarios.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from purple_team.scenarios import (
    get_all_scenarios,
    SensitiveFileAccessScenario,
    FailedAuthenticationScenario,
    MassFileActivityScenario,
    IntegrityTamperingScenario,
    ThreatIntelToolScenario,
    AfterHoursTransferScenario,
    InsecureEncryptionScenario,
)


class TestPurpleScenarios(unittest.TestCase):
    """Test suite for individual Purple Team adversary scenarios."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_purple.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        self.engine = DetectionEngine(self.config, self.db, self.logger, load_default_rules=True)
        self.event_bus.subscribe(self.engine.evaluate)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_all_scenarios_instantiation(self):
        """Verify all 8 scenarios load and have valid metadata."""
        scenarios = get_all_scenarios()
        self.assertEqual(len(scenarios), 8)
        for s in scenarios:
            self.assertTrue(s.scenario_id.startswith("PURPLE-"))
            self.assertIsNotNone(s.name)
            self.assertIsNotNone(s.mitre_tactic)
            self.assertIsNotNone(s.mitre_technique)
            self.assertTrue(s.expected_rule_id.startswith("SFTM-"))


if __name__ == "__main__":
    unittest.main()
