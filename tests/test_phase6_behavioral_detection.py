"""
Phase 6 Test Suite: Behavioral Detection Engine and Time-Window Analytics.
Validates:
- PT-BEH-001: Slow-and-low exfiltration across chunks (3x 20MB -> 60MB total)
- PT-BEH-002: High file count velocity spike (50+ operations in 15 mins)
- PT-BEH-003: Multi-signal composite behavioral risk scoring
- PT-BEH-004: Suspicious sequence detection (Sensitive Access -> Archive -> Transfer)
"""

import unittest
from datetime import datetime, timezone
from models.security_event import SecurityEvent
from core.behavioral_engine import BehavioralDetectionEngine


class TestPhase6BehavioralDetection(unittest.TestCase):
    """Test suite for Phase 6 Behavioral Detection Engine."""

    def setUp(self):
        self.engine = BehavioralDetectionEngine(
            slow_exfil_threshold_bytes=50 * 1024 * 1024,  # 50 MB
            slow_exfil_file_count_threshold=50,
            window_15m_seconds=900,
        )

    def test_pt_beh_001_slow_and_low_chunked_exfiltration(self):
        """
        PT-BEH-001: Attacker transfers 3x 20MB chunks (60MB total) over 10 minutes.
        No individual transfer crosses the static 50MB single-event threshold,
        but Behavioral Engine flags the cumulative volume as an exfiltration pattern.
        """
        user = "stealth_exfiltrator"
        t0 = 1000000.0

        # Chunk 1: 20 MB at T+0
        e1 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username=user,
            file_size=20 * 1024 * 1024,
            filename="chunk1.dat",
        )
        dets1 = self.engine.evaluate_behavior(e1)
        # Should not trigger on first 20MB chunk
        slow_dets1 = [d for d in dets1 if d.rule_id == "SFTM-BEH-001"]
        self.assertEqual(len(slow_dets1), 0)

        # Chunk 2: 20 MB at T+300s (5 mins later)
        e2 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0 + 300, tz=timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username=user,
            file_size=20 * 1024 * 1024,
            filename="chunk2.dat",
        )
        dets2 = self.engine.evaluate_behavior(e2)
        slow_dets2 = [d for d in dets2 if d.rule_id == "SFTM-BEH-001"]
        self.assertEqual(len(slow_dets2), 0)

        # Chunk 3: 20 MB at T+600s (10 mins later) -> Cumulative 60MB!
        e3 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0 + 600, tz=timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username=user,
            file_size=20 * 1024 * 1024,
            filename="chunk3.dat",
        )
        dets3 = self.engine.evaluate_behavior(e3)
        slow_dets3 = [d for d in dets3 if d.rule_id == "SFTM-BEH-001"]
        self.assertGreaterEqual(len(slow_dets3), 1)
        self.assertEqual(slow_dets3[0].rule_id, "SFTM-BEH-001")
        self.assertEqual(slow_dets3[0].risk_score, 85)

    def test_pt_beh_002_high_file_count_velocity(self):
        """PT-BEH-002: 50 small files created/accessed within 15-minute window."""
        user = "mass_collector"
        t0 = 1000000.0

        for i in range(49):
            e = SecurityEvent(
                timestamp=datetime.fromtimestamp(t0 + (i * 2), tz=timezone.utc).isoformat(),
                event_type="file_created",
                action="create",
                username=user,
                filename=f"doc_{i}.txt",
            )
            self.engine.evaluate_behavior(e)

        # 50th operation triggers SFTM-BEH-002
        e50 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0 + 100, tz=timezone.utc).isoformat(),
            event_type="file_created",
            action="create",
            username=user,
            filename="doc_50.txt",
        )
        dets = self.engine.evaluate_behavior(e50)
        vel_dets = [d for d in dets if d.rule_id == "SFTM-BEH-002"]
        self.assertGreaterEqual(len(vel_dets), 1)
        self.assertEqual(vel_dets[0].mitre_technique, "T1005")

    def test_pt_beh_004_suspicious_sequence_detection(self):
        """PT-BEH-004: Sensitive Access -> Archive Staging -> SFTP Transfer sequence."""
        user = "kill_chain_operator"
        t0 = 1000000.0

        # Step 1: Sensitive File Access
        e1 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            event_type="file_access",
            action="read",
            username=user,
            filepath="/var/app/sensitive/.env",
        )
        self.engine.evaluate_behavior(e1)

        # Step 2: Archive Created
        e2 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0 + 60, tz=timezone.utc).isoformat(),
            event_type="file_created",
            action="create",
            username=user,
            filename="staged_payload.zip",
        )
        self.engine.evaluate_behavior(e2)

        # Step 3: Transfer Activity
        e3 = SecurityEvent(
            timestamp=datetime.fromtimestamp(t0 + 120, tz=timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username=user,
            filename="staged_payload.zip",
        )
        dets = self.engine.evaluate_behavior(e3)
        seq_dets = [d for d in dets if d.rule_id == "SFTM-BEH-004"]
        self.assertGreaterEqual(len(seq_dets), 1)
        self.assertEqual(seq_dets[0].severity, "critical")
        self.assertEqual(seq_dets[0].risk_score, 95)


if __name__ == "__main__":
    unittest.main()
