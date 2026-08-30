"""
Phase 12 Test Suite: Real FTP/FTPS Telemetry and Scenario Validation.
Validates:
- Real FTP Socket Server listener and multi-threaded session management
- PT-FTP-001: Authentication failure detection over live FTP socket
- PT-FTP-002: Real file upload (STOR), download (RETR), and deletion (DELE)
- Automatic SHA-256 hash calculation and byte tracking over live data sockets
- EventNormalizer & EventBus routing of ftp.* canonical event types
"""

from ftplib import FTP, error_perm
import os
from pathlib import Path
import tempfile
import time
import unittest

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from ftp_monitor import FTPListener, FTP_AUTH_SUCCESS, FTP_AUTH_FAILURE, FTP_FILE_UPLOAD, FTP_FILE_DOWNLOAD, FTP_FILE_DELETE


class TestPhase12RealFTPTelemetry(unittest.TestCase):
    """Test suite for Phase 12 Real FTP Telemetry Sensor."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_ftp_lab_")
        self.ftp_root = os.path.join(self.temp_dir.name, "ftp_root")
        Path(self.ftp_root).mkdir(parents=True, exist_ok=True)

        self.db_path = os.path.join(self.temp_dir.name, "ftp_test.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)

        self.event_bus.subscribe(self.detection_engine.evaluate)

        self.captured_events = []
        self.captured_detections = []
        self.event_bus.subscribe(lambda e: self.captured_events.append(e))
        self.detection_engine.register_callback(lambda d: self.captured_detections.append(d))

        # Start live FTP sensor
        self.ftp_port = 21211
        self.listener = FTPListener(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
            port=self.ftp_port,
        )
        self.listener.start_sync(root_dir=self.ftp_root)
        time.sleep(0.3)

    def tearDown(self):
        if hasattr(self, "listener"):
            self.listener.stop()
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_pt_ftp_001_authentication_failures_over_socket(self):
        """PT-FTP-001: Failed authentication attempts over live FTP socket trigger auth failure events."""
        ftp = FTP()
        ftp.connect("127.0.0.1", self.ftp_port, timeout=5)

        with self.assertRaises(error_perm):
            ftp.login("intruder_ftp", "BadPass123")
        ftp.quit()

        time.sleep(0.3)

        auth_fails = [e for e in self.captured_events if e.event_type == FTP_AUTH_FAILURE]
        self.assertGreaterEqual(len(auth_fails), 1)
        self.assertEqual(auth_fails[0].username, "intruder_ftp")
        self.assertEqual(auth_fails[0].protocol, "FTP")
        self.assertEqual(auth_fails[0].status, "auth_failed")

    def test_pt_ftp_002_file_upload_download_and_deletion(self):
        """PT-FTP-002: Real file upload (STOR), download (RETR), and deletion (DELE) over live data sockets."""
        ftp = FTP()
        ftp.connect("127.0.0.1", self.ftp_port, timeout=5)
        ftp.login("ftpuser", "ftpuser")

        # 1. Upload
        local_payload = b"Financial quarterly ledger records for Q3."
        local_file = os.path.join(self.temp_dir.name, "ledger.txt")
        with open(local_file, "wb") as f:
            f.write(local_payload)

        with open(local_file, "rb") as f:
            ftp.storbinary("STOR ledger.txt", f)

        time.sleep(0.3)

        uploads = [e for e in self.captured_events if e.event_type == FTP_FILE_UPLOAD]
        self.assertGreaterEqual(len(uploads), 1)
        self.assertEqual(uploads[0].filename, "ledger.txt")
        self.assertEqual(uploads[0].file_size, len(local_payload))
        self.assertIsNotNone(uploads[0].hash_after)

        # 2. Download
        downloaded = []
        ftp.retrbinary("RETR ledger.txt", downloaded.append)
        time.sleep(0.3)

        downloads = [e for e in self.captured_events if e.event_type == FTP_FILE_DOWNLOAD]
        self.assertGreaterEqual(len(downloads), 1)
        self.assertEqual(downloads[0].filename, "ledger.txt")

        # 3. Delete
        ftp.delete("ledger.txt")
        ftp.quit()
        time.sleep(0.3)

        deletions = [e for e in self.captured_events if e.event_type == FTP_FILE_DELETE]
        self.assertGreaterEqual(len(deletions), 1)
        self.assertEqual(deletions[0].filename, "ledger.txt")


if __name__ == "__main__":
    unittest.main()
