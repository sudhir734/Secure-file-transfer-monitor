"""
Unit tests for Dual-Engine Database architecture and PostgreSQL adapter.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config, DatabaseConfig
from database import Database, PostgresConnectionWrapper, POSTGRES_AVAILABLE
from models.security_event import SecurityEvent
from models.detection_rule import Detection
from models.incident import Incident


class TestPostgresAdapterAndDualEngine(unittest.TestCase):
    """Test suite for database abstraction and PostgreSQL connection wrapper."""

    def test_sql_placeholder_translation(self):
        """Verify PostgresConnectionWrapper translates '?' to '%s' while preserving string literals."""
        wrapper = PostgresConnectionWrapper(None)

        sql1 = "SELECT * FROM transfers WHERE username = ? AND protocol = ?"
        translated1 = wrapper._translate_sql(sql1)
        self.assertEqual(translated1, "SELECT * FROM transfers WHERE username = %s AND protocol = %s")

        # Test with string literal containing question marks
        sql2 = "SELECT * FROM alerts WHERE message = 'Is this working?' AND severity = ?"
        translated2 = wrapper._translate_sql(sql2)
        self.assertEqual(translated2, "SELECT * FROM alerts WHERE message = 'Is this working?' AND severity = %s")

    def test_graceful_fallback_when_postgres_unreachable(self):
        """Verify Database falls back gracefully to SQLite when PostgreSQL host is unreachable."""
        temp_dir = tempfile.TemporaryDirectory()
        sqlite_fallback_path = os.path.join(temp_dir.name, "fallback.db")

        config = DatabaseConfig(
            db_type="postgres",
            path=sqlite_fallback_path,
            host="127.0.0.1",
            port=59999,  # Unreachable port
            name="non_existent_sftm_db",
            user="invalid_user",
            password="invalid_password",
        )

        db = Database(config)
        # Should gracefully fall back to SQLite without crashing
        self.assertEqual(db.db_type, "sqlite")

        # Verify operations work on the fallback database
        ev = SecurityEvent(
            event_type="file_created",
            source="filesystem",
            action="create",
            filename="fallback_test.txt",
        )
        ev_id = db.add_security_event(ev)
        self.assertGreaterEqual(ev_id, 1)

        events = db.get_security_events(limit=5)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["filename"], "fallback_test.txt")

        temp_dir.cleanup()

    def test_dual_engine_sqlite_initialization(self):
        """Verify SQLite mode functions with Config and DatabaseConfig instances."""
        temp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(temp_dir.name, "test_dual.db")

        config = Config()
        config.database.db_type = "sqlite"
        config.database.path = db_path

        db = Database(config)
        self.assertEqual(db.db_type, "sqlite")

        # Add Detection & Incident
        det = Detection(
            rule_id="SFTM-PATH-001",
            severity="critical",
            mitre_technique="T1083",
            mitre_tactic="Discovery",
            message="Restricted path accessed",
        )
        db.add_detection(det)

        inc = Incident(
            incident_id="INC-DUAL01",
            title="Dual Engine Incident",
            severity="high",
            primary_user="engineer",
        )
        db.add_incident(inc)

        incidents = db.get_incidents(limit=5)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], "INC-DUAL01")

        temp_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
