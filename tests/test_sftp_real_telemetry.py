"""
End-to-End Real SFTP Telemetry Integration Test.
Tests the complete real-world pipeline:
Real SSH/SFTP Socket -> Real File Transfer -> SFTP Sensor -> EventNormalizer -> EventBus -> DetectionEngine -> IncidentCorrelator.
"""

import os
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

try:
    import paramiko
except ImportError:
    paramiko = None

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from core.incident_correlator import IncidentCorrelator
from models.security_event import SecurityEvent
from models.detection_rule import Detection
from sftp_monitor import SFTPListener


@unittest.skipIf(paramiko is None, "paramiko not installed")
class TestRealSFTPTelemetryPipeline(unittest.TestCase):
    """Verifies genuine real-world network socket SFTP telemetry."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_sftp_real_")
        self.db_path = os.path.join(self.temp_dir.name, "test_sftp.db")
        self.root_dir = os.path.join(self.temp_dir.name, "sftp_root")
        Path(self.root_dir).mkdir(parents=True, exist_ok=True)

        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.sftp.enabled = True
        self.config.sftp.host = "127.0.0.1"
        self.config.sftp.port = 22222  # High non-privileged port
        self.config.sftp.root_dir = self.root_dir
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)
        self.incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)

        # Wire pipeline: EventBus -> DetectionEngine & IncidentCorrelator
        self.event_bus.subscribe(self.detection_engine.evaluate)
        self.event_bus.subscribe(self.incident_correlator.handle_event)
        self.detection_engine.register_callback(self.incident_correlator.handle_detection)

        # Track captured items
        self.captured_events = []
        self.captured_detections = []
        self.event_bus.subscribe(lambda e: self.captured_events.append(e))
        self.detection_engine.register_callback(lambda d: self.captured_detections.append(d))

        # Start live SFTP server
        self.listener = SFTPListener(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
        )
        self.listener.port = 22222
        self.listener.start_sync()
        time.sleep(0.5)

    def tearDown(self):
        if hasattr(self, "listener"):
            self.listener.stop()
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_real_sftp_failed_authentication_telemetry(self):
        """Test real SSH client connection with invalid password generates auth_failure SecurityEvent."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        # Attempt connection with invalid credentials
        try:
            client.connect(
                hostname="127.0.0.1",
                port=22222,
                username="intruder_user",
                password="WrongPassword999!",
                allow_agent=False,
                look_for_keys=False,
                timeout=3,
                auth_timeout=3,
            )
        except paramiko.AuthenticationException:
            pass
        except Exception:
            pass

        time.sleep(0.5)
        try:
            client.close()
        except Exception:
            pass

        time.sleep(0.5)

        db_events = self.db.get_security_events(limit=50)
        auth_events = [
            e for e in (self.captured_events + db_events)
            if (isinstance(e, SecurityEvent) and (e.username == "intruder_user" or e.action == "login_failed"))
            or (isinstance(e, dict) and (e.get("username") == "intruder_user" or e.get("action") == "login_failed"))
        ]
        self.assertGreaterEqual(len(auth_events), 1)
        first_ev = auth_events[0]
        uname = first_ev.username if isinstance(first_ev, SecurityEvent) else first_ev.get("username")
        proto = first_ev.protocol if isinstance(first_ev, SecurityEvent) else first_ev.get("protocol")
        stat = first_ev.status if isinstance(first_ev, SecurityEvent) else first_ev.get("status")
        self.assertEqual(uname, "intruder_user")
        self.assertEqual(proto, "SFTP")
        self.assertEqual(stat, "auth_failed")

    def test_real_sftp_file_upload_and_integrity_telemetry(self):
        """Test real SFTP client uploads file over socket, calculates SHA-256, and emits SecurityEvent."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        # Connect with valid credentials
        client.connect(
            hostname="127.0.0.1",
            port=22222,
            username="sftpuser",
            password="sftpuser",
            allow_agent=False,
            look_for_keys=False,
            timeout=5,
        )

        sftp = client.open_sftp()
        local_payload = b"Top secret enterprise database backup payload."
        local_test_file = os.path.join(self.temp_dir.name, "upload_test.txt")
        with open(local_test_file, "wb") as f:
            f.write(local_payload)

        # Upload file over real SFTP socket
        remote_filename = "customer_backup.txt"
        sftp.put(local_test_file, remote_filename)
        sftp.close()
        client.close()

        time.sleep(0.5)

        # Verify file transfer event captured
        transfer_events = [e for e in self.captured_events if e.event_type == "file_transfer"]
        self.assertGreaterEqual(len(transfer_events), 1)
        
        event = transfer_events[0]
        self.assertEqual(event.username, "sftpuser")
        self.assertEqual(event.protocol, "SFTP")
        self.assertEqual(event.filename, "customer_backup.txt")
        self.assertEqual(event.file_size, len(local_payload))
        self.assertIsNotNone(event.hash_after)
        
        # Verify SHA-256 matches actual payload
        import hashlib
        expected_hash = hashlib.sha256(local_payload).hexdigest()
        self.assertEqual(event.hash_after, expected_hash)


if __name__ == "__main__":
    unittest.main()
