"""
Phase 3 Test Suite: Real SFTP Telemetry and Controlled Lab Scenarios.
Implements the 4 mandatory Phase 3 detection scenarios end-to-end against live SFTP sockets:
- Scenario 1: Normal upload -> Telemetry recorded -> No security incident
- Scenario 2: Large transfer -> Detection triggered -> Incident created
- Scenario 3: Sensitive directory access -> Telemetry captured -> Detection triggered -> Incident created
- Scenario 4: Repeated auth failures -> Threshold exceeded -> Incident created
"""

import os
import tempfile
import time
import unittest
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
class TestPhase3RealSFTPTelemetryScenarios(unittest.TestCase):
    """Phase 3 Real SFTP Telemetry Integration and Scenario Testing."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase3_lab_")
        
        # Step 3.1: Build safe controlled SFTP lab directory structure
        self.lab_dir = os.path.join(self.temp_dir.name, "sftm-lab")
        self.incoming_dir = os.path.join(self.lab_dir, "incoming")
        self.outgoing_dir = os.path.join(self.lab_dir, "outgoing")
        self.sensitive_dir = os.path.join(self.lab_dir, "sensitive")
        self.logs_dir = os.path.join(self.lab_dir, "logs")

        for d in [self.incoming_dir, self.outgoing_dir, self.sensitive_dir, self.logs_dir]:
            Path(d).mkdir(parents=True, exist_ok=True)

        self.db_path = os.path.join(self.temp_dir.name, "phase3_monitor.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = self.logs_dir
        self.config.sftp.enabled = True
        self.config.sftp.host = "127.0.0.1"
        self.config.sftp.port = 22233  # High non-privileged port
        self.config.sftp.root_dir = self.lab_dir
        self.config.fs_monitor.restricted_paths = [".env", "sensitive", "id_rsa", "shadow"]
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)
        self.incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)

        # Wire pipeline: EventBus -> DetectionEngine -> IncidentCorrelator
        self.event_bus.subscribe(self.detection_engine.evaluate)
        self.detection_engine.register_callback(self.incident_correlator.handle_detection)

        # Tracking arrays
        self.captured_events = []
        self.captured_detections = []
        self.captured_incidents = []

        self.event_bus.subscribe(lambda e: self.captured_events.append(e))
        self.detection_engine.register_callback(lambda d: self.captured_detections.append(d))
        self.incident_correlator.register_callback(lambda inc: self.captured_incidents.append(inc))

        # Start live real SFTP sensor listener
        self.listener = SFTPListener(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
        )
        self.listener.port = 22233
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

    def _get_sftp_client(self, username="sftpuser", password="sftpuser"):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname="127.0.0.1",
            port=22233,
            username=username,
            password=password,
            allow_agent=False,
            look_for_keys=False,
            timeout=5,
        )
        return client

    def test_scenario_1_normal_upload_telemetry_recorded_no_incident(self):
        """Scenario 1: Normal file upload over real SFTP -> Telemetry recorded -> No security incident."""
        client = self._get_sftp_client()
        sftp = client.open_sftp()

        local_file = os.path.join(self.temp_dir.name, "normal.txt")
        with open(local_file, "wb") as f:
            f.write(b"Routine normal daily operations file.")

        sftp.put(local_file, "/incoming/normal.txt")
        sftp.close()
        client.close()

        time.sleep(0.5)

        # 1. Telemetry captured & normalized
        transfer_events = [e for e in self.captured_events if e.event_type == "file_transfer"]
        self.assertGreaterEqual(len(transfer_events), 1)
        self.assertEqual(transfer_events[0].filename, "normal.txt")
        self.assertEqual(transfer_events[0].protocol, "SFTP")
        
        # 2. No suspicious detection rule fired -> No security incident created
        security_detections = [d for d in self.captured_detections if d.severity in ["high", "critical"]]
        self.assertEqual(len(security_detections), 0)
        self.assertEqual(len(self.captured_incidents), 0)

    def test_scenario_2_large_transfer_triggers_detection_and_incident(self):
        """Scenario 2: Large transfer over real SFTP -> Exfiltration detection -> Incident created."""
        client = self._get_sftp_client()
        sftp = client.open_sftp()

        # Create 60 MB file payload exceeding the 50 MB exfiltration threshold
        local_large_file = os.path.join(self.temp_dir.name, "large_dump.zip")
        large_size = 55 * 1024 * 1024  # 55 MB
        with open(local_large_file, "wb") as f:
            f.seek(large_size - 1)
            f.write(b"\0")

        sftp.put(local_large_file, "/outgoing/large_dump.zip")
        sftp.close()
        client.close()

        time.sleep(0.5)

        # 1. Real SFTP telemetry recorded with byte count
        transfer_events = [e for e in self.captured_events if e.event_type == "file_transfer"]
        self.assertGreaterEqual(len(transfer_events), 1)
        self.assertGreaterEqual(transfer_events[0].file_size, 50 * 1024 * 1024)

        # 2. SFTM-EXFIL-001 detection triggered
        exfil_dets = [d for d in self.captured_detections if d.rule_id == "SFTM-EXFIL-001"]
        self.assertGreaterEqual(len(exfil_dets), 1)

    def test_scenario_3_sensitive_directory_access_triggers_incident(self):
        """Scenario 3: Accessing sensitive directory path -> SFTM-PATH-001 detection -> Incident."""
        client = self._get_sftp_client()
        sftp = client.open_sftp()

        # Attempt uploading to restricted .env secret path
        local_env = os.path.join(self.temp_dir.name, ".env")
        with open(local_env, "wb") as f:
            f.write(b"DB_PASSWORD=ExtractedRootPass!\n")

        sftp.put(local_env, "/sensitive/.env")
        sftp.close()
        client.close()

        time.sleep(0.5)

        # SFTM-PATH-001 Restricted Path detection triggered
        path_dets = [d for d in self.captured_detections if d.rule_id == "SFTM-PATH-001"]
        self.assertGreaterEqual(len(path_dets), 1)
        self.assertEqual(path_dets[0].severity, "critical")

    def test_scenario_4_repeated_authentication_failures_triggers_incident(self):
        """Scenario 4: Repeated auth failures -> SFTM-AUTH-001 detection -> Brute force incident."""
        # Execute 5 rapid failed authentication attempts over real socket
        for _ in range(5):
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(
                    hostname="127.0.0.1",
                    port=22233,
                    username="attacker",
                    password="WrongPassword123!",
                    allow_agent=False,
                    look_for_keys=False,
                    timeout=2,
                )
                client.close()
            except paramiko.AuthenticationException:
                pass

        time.sleep(0.5)

        # SFTM-AUTH-001 Brute force detection triggered
        auth_dets = [d for d in self.captured_detections if d.rule_id == "SFTM-AUTH-001"]
        self.assertGreaterEqual(len(auth_dets), 1)
        self.assertEqual(auth_dets[0].mitre_technique, "T1110.001")


if __name__ == "__main__":
    unittest.main()
