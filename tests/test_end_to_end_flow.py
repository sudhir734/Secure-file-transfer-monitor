"""
End-to-End Pipeline Demonstration & Test for SFTM Phase 1.
Demonstrates the full event lifecycle:
FileSystem Monitor -> SecurityEvent -> EventBus -> Database & AlertEngine
"""

import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from alert_engine import AlertEngine
from config import Config
from core.event_bus import EventBus
from database import Database
from fs_monitor import FileSystemMonitor
from logger import get_logger
from models.security_event import SecurityEvent


class TestEndToEndFlow(unittest.TestCase):
    """End-to-end integration test demonstrating the complete Phase 1 event architecture."""

    def test_full_pipeline_demonstration(self):
        """
        Execute full lifecycle test:
        1. Initialize isolated environment (Config, DB, Logger, EventBus, AlertEngine, FSMonitor).
        2. Wire AlertEngine to EventBus.
        3. Wire FSMonitor to EventBus.
        4. Create a test sensitive file and a regular file.
        5. Verify SecurityEvent is generated, routed via EventBus, persisted in SQLite, and evaluated by AlertEngine.
        """
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = os.path.join(temp_dir, "e2e_monitor.db")
            log_dir = os.path.join(temp_dir, "logs")

            config = Config()
            config.database.path = db_path
            config.log.path = log_dir
            config.fs_monitor.watch_path = temp_dir
            config.ensure_dirs()

            db = Database(db_path)
            logger = get_logger(config.log)
            event_bus = EventBus()
            alert_engine = AlertEngine(config, db, logger)

            # Subscribe AlertEngine to the EventBus
            event_bus.subscribe(alert_engine.handle_security_event)

            # Track events received by an external subscriber to confirm decoupling
            bus_captured_events = []
            event_bus.subscribe(lambda ev: bus_captured_events.append(ev))

            fs_monitor = FileSystemMonitor(
                config=config,
                db=db,
                logger=logger,
                event_bus=event_bus,
            )

            # --- Step 1: Simulate regular file creation ---
            doc_path = os.path.join(temp_dir, "annual_report.pdf")
            with open(doc_path, "w") as f:
                f.write("Q4 Financial Results")

            class DirectWatchdogEvent:
                def __init__(self, path):
                    self.src_path = path
                    self.is_directory = False
                    self.dest_path = None

            # Process file creation
            fs_monitor.on_created(DirectWatchdogEvent(doc_path))

            # Verify EventBus received canonical SecurityEvent
            self.assertEqual(len(bus_captured_events), 1)
            event1 = bus_captured_events[0]
            self.assertIsInstance(event1, SecurityEvent)
            self.assertEqual(event1.event_type, "file_created")
            self.assertEqual(event1.source, "filesystem")
            self.assertEqual(event1.filename, "annual_report.pdf")
            self.assertEqual(event1.protocol, "LOCAL_FS")
            self.assertTrue(event1.validate())

            # Verify Database security_events table contains the event
            db_events = db.get_security_events()
            self.assertEqual(len(db_events), 1)
            self.assertEqual(db_events[0]["event_id"], event1.event_id)
            self.assertEqual(db_events[0]["filename"], "annual_report.pdf")

            # --- Step 2: Trigger Alert via Restricted/Suspicious File ---
            # Mimikatz or suspicious script to trigger ThreatIntel rule in AlertEngine
            suspicious_path = os.path.join(temp_dir, "mimikatz.exe")
            with open(suspicious_path, "w") as f:
                f.write("MZ-binary-content")

            fs_monitor.on_created(DirectWatchdogEvent(suspicious_path))

            # Verify second event published
            self.assertEqual(len(bus_captured_events), 2)
            event2 = bus_captured_events[1]
            self.assertEqual(event2.filename, "mimikatz.exe")

            # Verify AlertEngine caught suspicious threat intel match from EventBus
            alerts = db.get_unacknowledged_alerts()
            self.assertGreaterEqual(len(alerts), 1)
            threat_intel_alerts = [a for a in alerts if "Threat Intel match" in a["message"] or "mimikatz" in a["filename"].lower()]
            self.assertGreaterEqual(len(threat_intel_alerts), 1)
            self.assertEqual(threat_intel_alerts[0]["severity"], "high")

            # Print demonstration verification output
            print("\n" + "=" * 60)
            print(" [PASS] End-to-End Pipeline Demonstration Successful")
            print("=" * 60)
            print(f" 1. Normalized Event ID: {event1.event_id}")
            print(f" 2. Event Type:         {event1.event_type}")
            print(f" 3. Event Source:       {event1.source}")
            print(f" 4. Event File:         {event1.filename}")
            print(f" 5. Event SHA-256 Hash: {event1.hash_after}")
            print("=" * 60 + "\n")

            # Clean up logger file handles before temp dir exit on Windows
            if hasattr(logger, "logger"):
                for handler in list(logger.logger.handlers):
                    handler.close()
                    logger.logger.removeHandler(handler)



if __name__ == "__main__":
    unittest.main()
