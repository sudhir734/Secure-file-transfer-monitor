"""
Phase 5 Test Suite: Incident Correlation Engine and Attack Sequence Reconstruction.
Validates:
- Evidence-based multi-factor correlation scoring matrix
- Attack sequence pattern detection (Exfiltration Kill Chain, Account Takeover)
- Severity and Risk Score escalation (single alert risk 10 -> multi-stage risk 95)
- Chronological timeline reconstruction
- Scenario PT-CORR-001: 4-stage kill chain produces ONE unified high-severity Incident
- Unrelated events for different users/IPs do not incorrectly merge.
"""

import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
import uuid

from config import Config
from database import Database
from logger import get_logger
from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence
from models.incident import Incident, IncidentStatus, IncidentSeverity
from core.incident_correlator import IncidentCorrelator


class TestPhase5IncidentCorrelation(unittest.TestCase):
    """Test suite for Phase 5 Behavioral Incident Correlator."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase5_")
        self.db_path = os.path.join(self.temp_dir.name, "test_corr.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.logger = get_logger(self.config.log)
        self.correlator = IncidentCorrelator(
            config=self.config,
            db=self.db,
            logger=self.logger,
            correlation_window_seconds=1800,
        )

    def tearDown(self):
        if hasattr(self, "logger") and hasattr(self.logger, "logger"):
            for handler in list(self.logger.logger.handlers):
                handler.close()
                self.logger.logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_correlation_scoring_matrix(self):
        """Test multi-dimensional evidence scoring matrix."""
        t1 = "2026-08-30T10:00:00+00:00"
        t2 = "2026-08-30T10:05:00+00:00"  # 5 mins later (+20)

        ev_a = SecurityEvent(
            timestamp=t1,
            event_type="auth_success",
            username="alice",
            source_ip="192.168.1.50",
            session_id="sess_123",
            filename="data.zip",
        )
        ev_b = SecurityEvent(
            timestamp=t2,
            event_type="file_transfer",
            username="alice",
            source_ip="192.168.1.50",
            session_id="sess_123",
            filename="data.zip",
        )

        # Same session (+50), user (+25), ip (+20), resource (+15), time (+20) = 130
        score = self.correlator.compute_correlation_score(ev_a, ev_b)
        self.assertEqual(score, 130)

    def test_pt_corr_001_multi_stage_kill_chain_correlates_to_one_incident(self):
        """
        Scenario PT-CORR-001:
        1. Failed login attempts (Auth Failure)
        2. Successful login (Account Access)
        3. Access test sensitive file (Discovery: .env)
        4. Create archive & upload large file (Exfiltration: 55MB)
        -> Validates ONE unified high-severity Incident with 95 Risk Score and complete timeline.
        """
        user = "adversary_x"
        ip = "198.51.100.25"
        sess = "sess_attack_01"

        # 1. Failed Logins
        e1 = SecurityEvent(
            timestamp="2026-08-30T10:01:00+00:00",
            event_type="auth_failure",
            action="login_failed",
            username=user,
            source_ip=ip,
            session_id=sess,
            status="auth_failed",
        )
        d1 = Detection(
            detection_id="det-001",
            timestamp=e1.timestamp,
            rule_id="SFTM-AUTH-001",
            rule_name="Brute Force Detection",
            severity="high",
            category="authentication",
            message="Multiple failed authentication attempts",
            mitre_technique="T1110.001",
            mitre_tactic="Credential Access",
            risk_score=75,
        )
        self.correlator.process_event(e1, detection=d1)

        # 2. Successful Login
        e2 = SecurityEvent(
            timestamp="2026-08-30T10:02:00+00:00",
            event_type="auth_success",
            action="login",
            username=user,
            source_ip=ip,
            session_id=sess,
            status="success",
        )
        self.correlator.process_event(e2)

        # 3. Sensitive Discovery (.env)
        e3 = SecurityEvent(
            timestamp="2026-08-30T10:03:00+00:00",
            event_type="file_access",
            action="read",
            username=user,
            source_ip=ip,
            session_id=sess,
            filepath="/var/app/sensitive/.env",
            filename=".env",
        )
        d3 = Detection(
            detection_id="det-003",
            timestamp=e3.timestamp,
            rule_id="SFTM-PATH-001",
            rule_name="Restricted Path Access",
            severity="critical",
            category="discovery",
            message="Restricted .env file accessed",
            mitre_technique="T1083",
            mitre_tactic="Discovery",
            risk_score=85,
        )
        self.correlator.process_event(e3, detection=d3)

        # 4. Large Transfer Exfiltration
        e4 = SecurityEvent(
            timestamp="2026-08-30T10:05:00+00:00",
            event_type="file_transfer",
            action="upload",
            username=user,
            source_ip=ip,
            session_id=sess,
            filepath="/outgoing/exfil.zip",
            filename="exfil.zip",
            file_size=55 * 1024 * 1024,
        )
        d4 = Detection(
            detection_id="det-004",
            timestamp=e4.timestamp,
            rule_id="SFTM-EXFIL-001",
            rule_name="Mass Data Exfiltration",
            severity="critical",
            category="exfiltration",
            message="Large file transfer over 50MB",
            mitre_technique="T1048.003",
            mitre_tactic="Exfiltration",
            risk_score=95,
        )
        inc = self.correlator.process_event(e4, detection=d4)

        # Assertions on Correlated Incident
        self.assertIsNotNone(inc)
        self.assertEqual(inc.severity, "critical")
        self.assertGreaterEqual(inc.risk_score, 95)
        self.assertGreaterEqual(inc.confidence, 80.0)
        self.assertEqual(inc.primary_user, user)
        self.assertEqual(inc.primary_source_ip, ip)
        
        # Verify chronological timeline reconstruction
        self.assertEqual(len(inc.timeline), 4)
        self.assertEqual(inc.timeline[0].event_type, "auth_failure")
        self.assertEqual(inc.timeline[-1].event_type, "file_transfer")
        
        # Verify MITRE tactic stitching
        self.assertIn("Credential Access", inc.mitre_tactics)
        self.assertIn("Discovery", inc.mitre_tactics)
        self.assertIn("Exfiltration", inc.mitre_tactics)

    def test_unrelated_users_and_ips_do_not_incorrectly_merge(self):
        """Verify unrelated events for different entities create separate independent incidents."""
        # User Alpha
        e_alpha = SecurityEvent(
            timestamp="2026-08-30T10:00:00+00:00",
            event_type="file_transfer",
            username="user_alpha",
            source_ip="10.0.0.1",
            filepath="/tmp/file1.txt",
        )
        d_alpha = Detection(
            detection_id="det-alpha",
            timestamp=e_alpha.timestamp,
            rule_id="SFTM-PATH-001",
            rule_name="Restricted Path",
            severity="high",
            category="path",
            message="Restricted path",
            risk_score=70,
        )
        inc_alpha = self.correlator.process_event(e_alpha, detection=d_alpha)

        # User Beta
        e_beta = SecurityEvent(
            timestamp="2026-08-30T10:00:00+00:00",
            event_type="file_transfer",
            username="user_beta",
            source_ip="10.0.0.2",
            filepath="/tmp/file2.txt",
        )
        d_beta = Detection(
            detection_id="det-beta",
            timestamp=e_beta.timestamp,
            rule_id="SFTM-PATH-001",
            rule_name="Restricted Path",
            severity="high",
            category="path",
            message="Restricted path",
            risk_score=70,
        )
        inc_beta = self.correlator.process_event(e_beta, detection=d_beta)

        self.assertIsNotNone(inc_alpha)
        self.assertIsNotNone(inc_beta)
        self.assertNotEqual(inc_alpha.incident_id, inc_beta.incident_id)
        self.assertEqual(inc_alpha.primary_user, "user_alpha")
        self.assertEqual(inc_beta.primary_user, "user_beta")


if __name__ == "__main__":
    unittest.main()
