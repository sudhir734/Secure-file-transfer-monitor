"""
Phase 23 Test Suite: Resilience, Failure Injection, and Security Hardening.
Validates:
- Telemetry Collector & Pipeline Health Monitoring (Status, Rate, Loss %).
- Fail-Safe event handling (Corrupt/malformed events quarantined to dead-letter store without crashing).
- High-volume backpressure queue protection (Bounded capacity, dropped counter, peak tracking).
- Database lock retry resilience with exponential backoff.
- Security Hardening: SHA-256 baseline verification over rules and configuration with tamper alert generation.
"""

import os
import sqlite3
import tempfile
import time
import unittest

from core.health_monitor import TelemetryHealthMonitor, CollectorStatus
from core.resilience_engine import ResilientEventQueue
from core.tamper_detector import ArtifactIntegrityGuard
from models.security_event import SecurityEvent


class TestPhase23ResilienceAndFailureHardening(unittest.TestCase):
    """Test suite for Phase 23 Resilience, Failure Testing, and Security Hardening."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase23_")
        self.health_monitor = TelemetryHealthMonitor(stale_timeout_seconds=2.0)
        self.resilient_queue = ResilientEventQueue(maxsize=10)
        self.tamper_guard = ArtifactIntegrityGuard()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_collector_health_lifecycle_and_loss_tracking(self):
        """Test collector state transitions (HEALTHY -> DEGRADED -> UNHEALTHY) and stage loss metrics."""
        # 1. Normal healthy ingestion
        self.health_monitor.record_collector_event("sftp", count=10)
        self.health_monitor.record_stage_normalized(count=10)
        self.health_monitor.record_stage_persisted(count=10)
        self.health_monitor.record_stage_evaluated(count=10)
        self.health_monitor.record_stage_correlated(count=2)

        health = self.health_monitor.get_collector_health("sftp")
        self.assertEqual(health.status, CollectorStatus.HEALTHY)
        self.assertEqual(health.events_ingested, 10)
        self.assertGreater(health.event_rate_per_min, 0.0)

        # 2. Pipeline loss calculation (0% loss)
        loss = self.health_monitor.get_pipeline_loss_metrics()
        self.assertEqual(loss.events_lost, 0)
        self.assertEqual(loss.loss_rate_pct, 0.0)

        # 3. Inject errors to transition collector to DEGRADED and UNHEALTHY
        self.health_monitor.record_collector_error("sftp", "Connection reset by peer")
        self.assertEqual(self.health_monitor.get_collector_health("sftp").status, CollectorStatus.DEGRADED)

        for _ in range(5):
            self.health_monitor.record_collector_error("sftp", "Socket bind failure")
        self.assertEqual(self.health_monitor.get_collector_health("sftp").status, CollectorStatus.UNHEALTHY)

        report = self.health_monitor.get_system_health_report()
        self.assertEqual(report["overall_status"], "UNHEALTHY")

    def test_failsafe_poison_pill_quarantine_does_not_crash(self):
        """Test that malformed/corrupt event payloads are safely quarantined to DeadLetterStore."""
        processed_events = []

        def dummy_handler(event: SecurityEvent):
            processed_events.append(event)

        # 1. Enqueue valid event
        valid_ev = SecurityEvent(
            event_type="file_access",
            source="filesystem",
            action="read",
            username="alice",
            filename="data.txt",
        )
        self.resilient_queue.enqueue(valid_ev)

        # 2. Enqueue poison pill / malformed event (invalid structure)
        self.resilient_queue.enqueue({"corrupt_field": None, "action": 12345})
        self.resilient_queue.enqueue("not_even_a_dictionary")

        # Process all 3 items
        self.assertTrue(self.resilient_queue.process_next(dummy_handler))
        self.assertFalse(self.resilient_queue.process_next(dummy_handler))
        self.assertFalse(self.resilient_queue.process_next(dummy_handler))

        # Valid event was processed, poison pills safely quarantined
        self.assertEqual(len(processed_events), 1)
        self.assertEqual(self.resilient_queue.dead_letter_store.count(), 2)

        quarantined = self.resilient_queue.dead_letter_store.get_quarantined_events()
        self.assertEqual(len(quarantined), 2)
        self.assertIn("not_even_a_dictionary", str(quarantined[1]["payload"]))

    def test_queue_backpressure_and_saturation_protection(self):
        """Test that burst ingestion saturating queue drops excess gracefully and tracks peak."""
        # Queue capacity is 10
        for i in range(10):
            res = self.resilient_queue.enqueue({"id": i})
            self.assertTrue(res)

        # 11th and 12th events trigger backpressure drop
        self.assertFalse(self.resilient_queue.enqueue({"id": 11}))
        self.assertFalse(self.resilient_queue.enqueue({"id": 12}))

        metrics = self.resilient_queue.get_metrics()
        self.assertEqual(metrics.current_queue_size, 10)
        self.assertEqual(metrics.max_queue_capacity, 10)
        self.assertEqual(metrics.peak_queue_size, 10)
        self.assertEqual(metrics.events_enqueued, 12)
        self.assertEqual(metrics.events_dropped, 2)

    def test_database_locked_exponential_backoff_retry(self):
        """Test retry logic on database lock contention."""
        attempts = 0

        def flaky_db_handler(event: SecurityEvent):
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise sqlite3.OperationalError("database is locked")
            # 3rd attempt succeeds

        ev = SecurityEvent(
            event_type="file_access",
            source="filesystem",
            action="read",
            username="bob",
            filename="data.txt",
        )
        self.resilient_queue.enqueue(ev)
        success = self.resilient_queue.process_next(flaky_db_handler)
        
        self.assertTrue(success)
        self.assertEqual(attempts, 3)

    def test_artifact_and_rule_integrity_tamper_detection(self):
        """Test cryptographic SHA-256 baseline tracking and modification alert generation."""
        # Create a mock detection rule file
        rule_file = os.path.join(self.temp_dir.name, "custom_rules.json")
        with open(rule_file, "w") as f:
            f.write('{"rule_id": "SFTM-TEST-001", "name": "Test Rule", "threshold": 5}')

        # 1. Register baseline
        initial_hash = self.tamper_guard.register_baseline(rule_file)
        self.assertIsNotNone(initial_hash)

        # 2. Verify clean state
        report_clean = self.tamper_guard.verify_integrity()
        self.assertTrue(report_clean.is_valid)
        self.assertEqual(report_clean.verified_files_count, 1)
        self.assertEqual(len(report_clean.tampered_files), 0)

        # 3. Simulate unauthorized tampering / modification
        with open(rule_file, "w") as f:
            f.write('{"rule_id": "SFTM-TEST-001", "name": "Tampered Rule", "threshold": 9999}')

        # 4. Verify tampering detected
        report_tampered = self.tamper_guard.verify_integrity()
        self.assertFalse(report_tampered.is_valid)
        self.assertEqual(len(report_tampered.tampered_files), 1)
        self.assertIn(rule_file, report_tampered.tampered_files)

        # 5. Generate Security Alert Event
        alert_event = self.tamper_guard.create_tamper_security_event(rule_file)
        self.assertEqual(alert_event.severity, "critical")
        self.assertEqual(alert_event.status, "tampered")
        self.assertIn("SECURITY ALERT", alert_event.metadata.get("alert", ""))


if __name__ == "__main__":
    unittest.main()
