"""
Unit tests for the SOC Operations Dashboard layout, rendering, and data integrity.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from logger import get_logger
from cli_dashboard import Dashboard
from models.incident import Incident
from models.detection_rule import Detection


class TestSOCDashboard(unittest.TestCase):
    """Test suite for SOC Operations Dashboard."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_dash.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.dashboard = Dashboard(self.config, self.db, self.logger)

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_dashboard_render_on_fresh_database(self):
        """Verify dashboard renders cleanly without errors on an empty database (Data Integrity)."""
        layout = self.dashboard.render()
        self.assertIsNotNone(layout)
        self.assertEqual(layout["header"].name, "header")
        self.assertEqual(layout["soc_banner"].name, "soc_banner")
        self.assertEqual(layout["body"]["left"]["incidents"].name, "incidents")

    def test_dashboard_render_with_populated_data(self):
        """Verify dashboard renders accurately with populated incidents and detections."""
        # Add detection
        det = Detection(
            rule_id="SFTM-PATH-001",
            severity="critical",
            mitre_technique="T1083",
            mitre_tactic="Discovery",
            message="Restricted path accessed",
        )
        self.db.add_detection(det)

        # Add incident
        inc = Incident(
            incident_id="INC-DEMO01",
            title="Correlated Attack",
            severity="critical",
            primary_user="bad_actor",
        )
        self.db.add_incident(inc)

        layout = self.dashboard.render()
        self.assertIsNotNone(layout)


if __name__ == "__main__":
    unittest.main()
