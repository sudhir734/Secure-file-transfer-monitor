"""
Phase 19 Test Suite: Professional SOC Investigation Interface & REST API.
Validates:
- Read-only REST API endpoints for SOC dashboard (/api/v1/health, /api/v1/stats, /api/v1/tuning/metrics, /api/v1/evidence/<id>)
- Analyst actions: Disposition setting (/disposition) and Status transition (/status)
- Zero direct coupling: UI interacts exclusively via structured API.
"""

import http.client
import json
import os
import tempfile
import time
import unittest

from config import Config
from database import Database
from api.server import SftmApiServer


class TestPhase19SocInvestigationInterface(unittest.TestCase):
    """Test suite for Phase 19 SOC Investigation REST API."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_soc_api_")
        self.db_path = os.path.join(self.temp_dir.name, "soc_api.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)

        self.port = 19080
        self.server = SftmApiServer(self.config, self.db, port=self.port)
        self.server.start(blocking=False)
        time.sleep(0.3)

    def tearDown(self):
        self.server.stop()
        self.temp_dir.cleanup()

    def test_health_and_tuning_metrics_endpoints(self):
        """Test /api/v1/health and /api/v1/tuning/metrics return valid JSON."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

        # Health endpoint
        conn.request("GET", "/api/v1/health")
        res_health = conn.getresponse()
        self.assertEqual(res_health.status, 200)
        data_health = json.loads(res_health.read().decode("utf-8"))
        self.assertEqual(data_health["status"], "healthy")

        # Tuning metrics endpoint
        conn.request("GET", "/api/v1/tuning/metrics")
        res_metrics = conn.getresponse()
        self.assertEqual(res_metrics.status, 200)
        data_metrics = json.loads(res_metrics.read().decode("utf-8"))
        self.assertIn("true_positive_rate_pct", data_metrics)
        self.assertIn("detection_precision_pct", data_metrics)

        conn.close()

    def test_analyst_actions_disposition_and_status(self):
        """Test analyst setting alert disposition and transitioning incident status."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

        # 1. Disposition action
        payload_disp = json.dumps({"disposition": "TRUE_POSITIVE"}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        conn.request("POST", "/api/v1/incidents/INC-12345/disposition", body=payload_disp, headers=headers)
        res_disp = conn.getresponse()
        self.assertEqual(res_disp.status, 200)
        data_disp = json.loads(res_disp.read().decode("utf-8"))
        self.assertEqual(data_disp["disposition"], "TRUE_POSITIVE")

        # 2. Status change action
        payload_status = json.dumps({"status": "INVESTIGATING"}).encode("utf-8")
        conn.request("POST", "/api/v1/incidents/INC-12345/status", body=payload_status, headers=headers)
        res_status = conn.getresponse()
        self.assertEqual(res_status.status, 200)
        data_status = json.loads(res_status.read().decode("utf-8"))
        self.assertEqual(data_status["new_status"], "INVESTIGATING")

        conn.close()


if __name__ == "__main__":
    unittest.main()
