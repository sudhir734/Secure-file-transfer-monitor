"""
Unit tests for FileSystemMonitor integration with EventBus, SecurityEvent normalization, and Database.
"""

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from core.event_bus import EventBus
from database import Database
from fs_monitor import FileSystemMonitor
from logger import get_logger
from models.security_event import SecurityEvent


class MockWatchdogEvent:
    """Mock watchdog file system event."""
    def __init__(self, src_path: str, is_directory: bool = False, dest_path: str = None):
        self.src_path = src_path
        self.is_directory = is_directory
        self.dest_path = dest_path


class TestFileSystemMonitorIntegration(unittest.TestCase):
    """Test suite for FileSystemMonitor normalized event pipeline."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_fs.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.fs_monitor.watch_path = self.temp_dir.name
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.bus = EventBus()

        self.published_events = []
        self.bus.subscribe(lambda event: self.published_events.append(event))

        self.monitor = FileSystemMonitor(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.bus,
        )

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_fs_event_pipeline_on_created(self):
        """Test on_created produces a SecurityEvent, publishes to EventBus, and persists to DB."""
        test_file = os.path.join(self.temp_dir.name, "report.pdf")
        with open(test_file, "w") as f:
            f.write("confidential content")

        mock_event = MockWatchdogEvent(src_path=test_file)
        self.monitor.on_created(mock_event)

        # Verify event was published to EventBus
        self.assertEqual(len(self.published_events), 1)
        sec_event = self.published_events[0]
        self.assertIsInstance(sec_event, SecurityEvent)
        self.assertEqual(sec_event.event_type, "file_created")
        self.assertEqual(sec_event.source, "filesystem")
        self.assertEqual(sec_event.action, "create")
        self.assertEqual(sec_event.filename, "report.pdf")
        self.assertIsNotNone(sec_event.hash_after)

        # Verify stored in SQLite security_events table
        db_events = self.db.get_security_events()
        self.assertEqual(len(db_events), 1)
        self.assertEqual(db_events[0]["event_id"], sec_event.event_id)
        self.assertEqual(db_events[0]["filename"], "report.pdf")

        # Verify legacy transfer logging was also preserved
        transfers = self.db.get_recent_transfers()
        self.assertEqual(len(transfers), 1)
        self.assertEqual(transfers[0]["filename"], "report.pdf")

    def test_fs_event_pipeline_on_modified(self):
        """Test on_modified produces a file_modified SecurityEvent."""
        test_file = os.path.join(self.temp_dir.name, "data.json")
        with open(test_file, "w") as f:
            f.write('{"status": "ok"}')

        mock_event = MockWatchdogEvent(src_path=test_file)
        self.monitor.on_modified(mock_event)

        self.assertEqual(len(self.published_events), 1)
        sec_event = self.published_events[0]
        self.assertEqual(sec_event.event_type, "file_modified")
        self.assertEqual(sec_event.action, "modify")

    def test_fs_event_pipeline_on_moved(self):
        """Test on_moved captures dest_path in metadata and sets file_moved."""
        src = os.path.join(self.temp_dir.name, "old.txt")
        dest = os.path.join(self.temp_dir.name, "new.txt")
        with open(dest, "w") as f:
            f.write("moved content")

        mock_event = MockWatchdogEvent(src_path=src, dest_path=dest)
        self.monitor.on_moved(mock_event)

        self.assertEqual(len(self.published_events), 1)
        sec_event = self.published_events[0]
        self.assertEqual(sec_event.event_type, "file_moved")
        self.assertEqual(sec_event.action, "move")
        self.assertEqual(sec_event.metadata.get("dest_path"), dest)

    def test_sensitive_file_detection_creates_alert(self):
        """Test accessing sensitive files (.env) triggers an alert while preserving SecurityEvent flow."""
        env_file = os.path.join(self.temp_dir.name, ".env")
        with open(env_file, "w") as f:
            f.write("SECRET_KEY=12345")

        mock_event = MockWatchdogEvent(src_path=env_file)
        self.monitor.on_created(mock_event)

        # Check alert was created
        alerts = self.db.get_unacknowledged_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "unauthorized_access")
        self.assertIn(".env", alerts[0]["message"])


if __name__ == "__main__":
    unittest.main()
