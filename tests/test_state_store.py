"""
Unit tests for StateStore checkpointing and crash recovery.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from core.state_store import StateStore


class TestStateStore(unittest.TestCase):
    """Test suite for StateStore checkpointing."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_state.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.db = Database(self.db_path)
        self.state_store = StateStore(self.db)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_save_and_load_checkpoint(self):
        """Verify saving and recovering component state."""
        state = {
            "entity_buffers": {"user1": [{"event_id": "ev-1", "ts": 1700000000}]},
            "active_incidents": {"user1": "INC-12345"},
        }
        saved = self.state_store.save_checkpoint("incident_correlator", state)
        self.assertTrue(saved)

        loaded = self.state_store.load_checkpoint("incident_correlator")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["active_incidents"]["user1"], "INC-12345")


if __name__ == "__main__":
    unittest.main()
