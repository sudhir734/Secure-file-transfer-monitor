"""
Phase 15 Test Suite: Cross-Protocol Correlation Engine.
Validates:
- Multi-protocol correlation across Filesystem, SFTP, FTP, and HTTPS
- Explainable confidence scoring (+20 Sensitive, +30 Archive, +40 External Transfer -> 90% Confidence)
- PT-CORR-001: 4-stage kill chain spanning Filesystem -> Archive -> SFTP merges into ONE CrossProtocolIncident
"""

import unittest
from datetime import datetime, timezone
from models.security_event import SecurityEvent
from core.cross_protocol_correlator import CrossProtocolCorrelationEngine


class TestPhase15CrossProtocolCorrelation(unittest.TestCase):
    """Test suite for Phase 15 Cross-Protocol Correlation Engine."""

    def setUp(self):
        self.correlator = CrossProtocolCorrelationEngine(correlation_window_seconds=600)

    def test_pt_corr_001_multi_protocol_kill_chain_generates_one_incident(self):
        """
        PT-CORR-001:
        1. Filesystem: Sensitive .env access
        2. Filesystem: Archive created (.zip)
        3. SFTP: External transfer upload
        -> Correlates into ONE high-confidence CrossProtocolIncident!
        """
        user = "advanced_persistent_threat"
        ip = "198.51.100.77"
        sess = "sess_xp_01"

        # Step 1: Filesystem sensitive file access
        e1 = SecurityEvent(
            timestamp="2026-08-30T10:00:00+00:00",
            event_type="file_access",
            source="filesystem",
            action="read",
            username=user,
            source_ip=ip,
            session_id=sess,
            protocol="LOCAL_FS",
            filepath="/var/app/sensitive/.env",
            filename=".env",
        )
        self.correlator.process_event(e1)

        # Step 2: Filesystem Archive creation
        e2 = SecurityEvent(
            timestamp="2026-08-30T10:00:30+00:00",
            event_type="file_created",
            source="filesystem",
            action="create",
            username=user,
            source_ip=ip,
            session_id=sess,
            protocol="LOCAL_FS",
            filepath="/tmp/staged_backup.zip",
            filename="staged_backup.zip",
        )
        self.correlator.process_event(e2)

        # Step 3: SFTP External Transfer
        e3 = SecurityEvent(
            timestamp="2026-08-30T10:01:00+00:00",
            event_type="sftp.file.upload",
            source="sftp_sensor",
            action="upload",
            username=user,
            source_ip=ip,
            session_id=sess,
            protocol="SFTP",
            filepath="/outgoing/staged_backup.zip",
            filename="staged_backup.zip",
            file_size=55 * 1024 * 1024,
        )
        incident = self.correlator.process_event(e3)

        self.assertIsNotNone(incident)
        self.assertEqual(incident.status, "OPEN")
        self.assertEqual(incident.severity, "critical")
        
        # Verify explainable confidence: Base(40) + Sensitive(20) + Archive(30) + ExternalTransfer(40) = 98 (capped)
        self.assertGreaterEqual(incident.confidence, 90.0)

        # Verify multi-protocol tracking
        self.assertIn("LOCAL_FS", incident.protocols)
        self.assertIn("SFTP", incident.protocols)
        self.assertIn(user, incident.related_users)
        self.assertEqual(len(incident.timeline), 3)

    def test_single_unrelated_event_does_not_trigger_cross_protocol_incident(self):
        """Single routine file event does not trigger a cross-protocol incident."""
        e = SecurityEvent(
            timestamp="2026-08-30T10:00:00+00:00",
            event_type="file_created",
            source="filesystem",
            action="create",
            username="normal_user",
            filename="notes.txt",
            filepath="/home/user/notes.txt",
        )
        inc = self.correlator.process_event(e)
        self.assertIsNone(inc)


if __name__ == "__main__":
    unittest.main()
