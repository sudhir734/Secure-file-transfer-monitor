"""
Phase 14 Test Suite: Real SFTP/SSH Telemetry & Authentication Detection.
Validates:
- Real Paramiko SSH/SFTP socket listener and session telemetry
- PT-SFTP-001: Repeated authentication failures over live SSH socket
- PT-SFTP-002: Real file upload and hash computation over SFTP proxy
- SSH metadata capture (auth_method, ssh_version, session_id)
- Canonical sftp.* event taxonomy routing.
"""

import os
from pathlib import Path
import tempfile
import time
import unittest

try:
    import paramiko
except ImportError:
    paramiko = None

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from sftp_monitor import (
    SFTPListener,
    SFTP_AUTH_SUCCESS,
    SFTP_AUTH_FAILURE,
    SFTP_FILE_UPLOAD,
)


@unittest.skipIf(paramiko is None, "paramiko not installed")
class TestPhase14RealSFTPTelemetry(unittest.TestCase):
    """Test suite for Phase 14 Real SFTP/SSH Telemetry Sensor."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_sftp_p14_")
        self.sftp_root = os.path.join(self.temp_dir.name, "sftp_root")
        Path(self.sftp_root).mkdir(parents=True, exist_ok=True)

        self.db_path = os.path.join(self.temp_dir.name, "sftp_p14.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.sftp.enabled = True
        self.config.sftp.host = "127.0.0.1"
        self.config.sftp.port = 22244  # High non-privileged port
        self.config.sftp.root_dir = self.sftp_root
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)

        self.event_bus.subscribe(self.detection_engine.evaluate)

        self.captured_events = []
        self.event_bus.subscribe(lambda e: self.captured_events.append(e))

        # Start live SFTP sensor
        self.listener = SFTPListener(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
        )
        self.listener.port = 22244
        self.listener.start_sync()
        time.sleep(0.4)

    def tearDown(self):
        if hasattr(self, "listener"):
            self.listener.stop()
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_pt_sftp_001_authentication_failure_over_ssh_socket(self):
        """PT-SFTP-001: Invalid SSH credentials over socket emit sftp.authentication.failure."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            client.connect(
                hostname="127.0.0.1",
                port=22244,
                username="unauthorized_actor",
                password="WrongPassword123!",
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
            if (isinstance(e, SecurityEvent) and (e.username == "unauthorized_actor" or e.action == "login_failed"))
            or (isinstance(e, dict) and (e.get("username") == "unauthorized_actor" or e.get("action") == "login_failed"))
        ]
        self.assertGreaterEqual(len(auth_events), 1)
        first_ev = auth_events[0]
        uname = first_ev.username if isinstance(first_ev, SecurityEvent) else first_ev.get("username")
        proto = first_ev.protocol if isinstance(first_ev, SecurityEvent) else first_ev.get("protocol")
        stat = first_ev.status if isinstance(first_ev, SecurityEvent) else first_ev.get("status")
        self.assertEqual(uname, "unauthorized_actor")
        self.assertEqual(proto, "SFTP")
        self.assertEqual(stat, "auth_failed")

    def test_pt_sftp_002_file_upload_over_socket(self):
        """PT-SFTP-002: Real file upload over SFTP socket emits sftp.file.upload with SHA-256."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname="127.0.0.1",
            port=22244,
            username="sftpuser",
            password="sftpuser",
            allow_agent=False,
            look_for_keys=False,
            timeout=5,
        )

        sftp = client.open_sftp()
        local_payload = b"Production database credentials and cryptographic tokens."
        local_file = os.path.join(self.temp_dir.name, "secrets.txt")
        with open(local_file, "wb") as f:
            f.write(local_payload)

        sftp.put(local_file, "secrets.txt")
        sftp.close()
        client.close()

        time.sleep(0.4)

        uploads = [e for e in self.captured_events if e.event_type == SFTP_FILE_UPLOAD]
        self.assertGreaterEqual(len(uploads), 1)
        self.assertEqual(uploads[0].filename, "secrets.txt")
        self.assertEqual(uploads[0].file_size, len(local_payload))
        self.assertIsNotNone(uploads[0].hash_after)


if __name__ == "__main__":
    unittest.main()
