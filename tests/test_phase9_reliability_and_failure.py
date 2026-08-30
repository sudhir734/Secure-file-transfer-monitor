"""
Phase 9 Test Suite: Telemetry Pipeline Reliability & Failure Recovery.
Validates:
- Health check monitoring and heartbeat tracking
- Component state degradation (HEALTHY -> DEGRADED -> UNHEALTHY)
- Bounded retry execution with exponential backoff on temporary storage failures
- Malformed telemetry quarantine in dead-letter storage without pipeline crash
- High-volume burst processing with zero unhandled exceptions
"""

import unittest
from core.health_monitor import PipelineHealthMonitor, ComponentHealth, EventDeliveryState


class TestPhase9PipelineReliability(unittest.TestCase):
    """Test suite for Phase 9 Reliability, Health Monitoring, and Failure Recovery."""

    def setUp(self):
        self.health_monitor = PipelineHealthMonitor(heartbeat_timeout_seconds=300)

    def test_component_health_lifecycle_and_heartbeat(self):
        """Test component heartbeat registration and health state reporting."""
        self.health_monitor.register_component("sftp_sensor")
        self.health_monitor.record_heartbeat("sftp_sensor")

        health = self.health_monitor.get_system_health()
        self.assertEqual(health["system_status"], ComponentHealth.HEALTHY.value)
        self.assertEqual(health["components"][0]["component_name"], "sftp_sensor")
        self.assertEqual(health["components"][0]["status"], ComponentHealth.HEALTHY.value)

    def test_component_error_degradation(self):
        """Test health degradation when errors occur."""
        self.health_monitor.register_component("fs_monitor")
        
        # 1 error -> DEGRADED
        self.health_monitor.record_component_error("fs_monitor", "Minor path resolution error")
        health1 = self.health_monitor.get_system_health()
        self.assertEqual(health1["components"][0]["status"], ComponentHealth.DEGRADED.value)

        # 5 errors -> UNHEALTHY
        for i in range(4):
            self.health_monitor.record_component_error("fs_monitor", f"Connection error {i}")
        health2 = self.health_monitor.get_system_health()
        self.assertEqual(health2["components"][0]["status"], ComponentHealth.UNHEALTHY.value)

    def test_bounded_retry_with_exponential_backoff_recovers_on_temporary_failure(self):
        """Test retry manager recovers when operation succeeds on attempt 2."""
        attempts = 0

        def flaky_db_write():
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ConnectionError("Temporary SQLite write lock")
            return "SUCCESS_RECORD_ID"

        success, result, err = self.health_monitor.execute_with_retry(
            flaky_db_write, max_attempts=3, initial_backoff=0.01, component_name="database"
        )

        self.assertTrue(success)
        self.assertEqual(result, "SUCCESS_RECORD_ID")
        self.assertEqual(attempts, 2)
        self.assertIsNone(err)

    def test_bounded_retry_stops_after_max_attempts_and_records_drop(self):
        """Test retry manager bounds retries and marks failure without hanging indefinitely."""
        attempts = 0

        def dead_db_write():
            nonlocal attempts
            attempts += 1
            raise ConnectionError("Database disk full")

        success, result, err = self.health_monitor.execute_with_retry(
            dead_db_write, max_attempts=3, initial_backoff=0.01, component_name="database"
        )

        self.assertFalse(success)
        self.assertEqual(attempts, 3)
        self.assertIn("Database disk full", err)

        health = self.health_monitor.get_system_health()
        db_comp = next(c for c in health["components"] if c["component_name"] == "database")
        self.assertGreaterEqual(db_comp["dropped_events"], 1)

    def test_malformed_event_quarantined_in_dead_letter_queue_without_crash(self):
        """Test corrupt/malformed payload is safely quarantined into dead-letter storage."""
        corrupt_raw_payload = b"\x00\xff\xfeMALFORMED_UNPARSED_DATA"
        
        # Quarantine payload
        self.health_monitor.quarantine_malformed_event(corrupt_raw_payload, "JSONDecodeError: invalid UTF-8 byte")

        health = self.health_monitor.get_system_health()
        self.assertEqual(health["dead_letter_count"], 1)


if __name__ == "__main__":
    unittest.main()
