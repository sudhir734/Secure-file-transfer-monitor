"""
Unit tests for SFTM REST API server.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from urllib.request import urlopen, Request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database import Database
from api.server import SftmApiServer
from models.incident import Incident


class TestApiServer(unittest.TestCase):
    """Test suite for SFTM REST API server."""

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.temp_dir.name, "test_api.db")
        cls.config = Config()
        cls.config.database.path = cls.db_path
        cls.db = Database(cls.db_path)

        # Seed sample incident
        inc = Incident(
            incident_id="INC-API001",
            title="REST API Test Incident",
            severity="critical",
            primary_user="api_tester",
        )
        cls.db.add_incident(inc)

        cls.port = 8189
        cls.server = SftmApiServer(cls.config, cls.db, host="127.0.0.1", port=cls.port)
        cls.server.start(blocking=False)
        time.sleep(0.3)  # Wait for server to bind

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp_dir.cleanup()

    def test_health_endpoint(self):
        """Verify GET /api/v1/health returns 200 OK and healthy status."""
        url = f"http://127.0.0.1:{self.port}/api/v1/health"
        with urlopen(url) as response:
            self.assertEqual(response.status, 200)
            data = json.loads(response.read().decode("utf-8"))
            self.assertEqual(data["status"], "healthy")
            self.assertEqual(data["version"], "0.2.0")

    def test_incidents_endpoint(self):
        """Verify GET /api/v1/incidents returns list containing seeded incident."""
        url = f"http://127.0.0.1:{self.port}/api/v1/incidents"
        with urlopen(url) as response:
            self.assertEqual(response.status, 200)
            data = json.loads(response.read().decode("utf-8"))
            self.assertGreaterEqual(data["count"], 1)
            self.assertEqual(data["incidents"][0]["incident_id"], "INC-API001")


if __name__ == "__main__":
    unittest.main()
