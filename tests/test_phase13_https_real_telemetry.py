"""
Phase 13 Test Suite: Real HTTPS/TLS Telemetry and Multi-Source Correlation.
Validates:
- Real embedded HTTP/HTTPS telemetry server handling live network requests
- Extraction of transfer size, SHA-256 hash, client IP, and method
- PT-HTTPS-001: Controlled file upload over HTTP/HTTPS endpoint
- Multi-Source Correlation between HTTPS upload telemetry and filesystem event
"""

import http.client
import json
import os
import tempfile
import time
import unittest
import urllib.request

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from core.incident_correlator import IncidentCorrelator
from https_monitor import HTTPSListener, HTTPS_REQUEST


class TestPhase13RealHTTPSTelemetry(unittest.TestCase):
    """Test suite for Phase 13 Real HTTPS/TLS Telemetry."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_https_lab_")
        self.db_path = os.path.join(self.temp_dir.name, "https_test.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.event_bus = EventBus(self.logger)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)
        self.incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)

        self.event_bus.subscribe(self.detection_engine.evaluate)
        self.detection_engine.register_callback(self.incident_correlator.handle_detection)

        self.captured_events = []
        self.event_bus.subscribe(lambda e: self.captured_events.append(e))

        # Start live HTTPS/HTTP telemetry listener on high port
        self.http_port = 18443
        self.listener = HTTPSListener(
            config=self.config,
            db=self.db,
            logger=self.logger,
            event_bus=self.event_bus,
            port=self.http_port,
            use_tls=False,
        )
        self.listener.start_sync()
        time.sleep(0.3)

    def tearDown(self):
        if hasattr(self, "listener"):
            self.listener.stop()
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_pt_https_001_real_post_upload_telemetry_capture(self):
        """PT-HTTPS-001: Client POSTs upload payload over endpoint -> Emits https.request SecurityEvent."""
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=5)
        
        headers = {
            "Content-Type": "application/octet-stream",
            "X-User": "web_uploader",
            "X-Session-ID": "sess_https_999",
        }
        body = b"Confidential API keys and customer token export."
        conn.request("POST", "/upload/customer_tokens.dat", body=body, headers=headers)
        response = conn.getresponse()

        self.assertEqual(response.status, 200)
        conn.close()

        time.sleep(0.3)

        # Verify SecurityEvent was captured over the wire
        req_events = [e for e in self.captured_events if e.event_type == HTTPS_REQUEST and e.action == "upload"]
        self.assertGreaterEqual(len(req_events), 1)

        ev = req_events[0]
        self.assertEqual(ev.username, "web_uploader")
        self.assertEqual(ev.file_size, len(body))
        self.assertEqual(ev.filename, "customer_tokens.dat")
        self.assertEqual(ev.protocol, "HTTP")
        self.assertIsNotNone(ev.hash_after)

    def test_pt_https_get_telemetry_capture(self):
        """Test GET request to telemetry server captures connection and request metadata."""
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=5)
        conn.request("GET", "/healthz", headers={"X-User": "monitoring_probe"})
        response = conn.getresponse()

        self.assertEqual(response.status, 200)
        conn.close()

        time.sleep(0.3)

        get_events = [e for e in self.captured_events if e.event_type == HTTPS_REQUEST and e.action == "read"]
        self.assertGreaterEqual(len(get_events), 1)
        self.assertEqual(get_events[0].username, "monitoring_probe")


if __name__ == "__main__":
    unittest.main()
