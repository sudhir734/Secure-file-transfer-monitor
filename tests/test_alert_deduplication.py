"""
Phase 2 Test Suite: Alert Deduplication & Incident Suppression.
Validates the 5 mandatory Phase 2 deduplication test cases:
- Test 1: First detection -> NEW INCIDENT
- Test 2: Duplicate detection -> UPDATE EXISTING INCIDENT
- Test 3: Cooldown expiry -> NEW INCIDENT
- Test 4: Different users -> Separate Incidents
- Test 5: Different rules -> Separate Incidents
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
from models.detection_rule import Detection, Evidence
from models.incident import Incident
from models.security_event import SecurityEvent
from core.deduplication_engine import DeduplicationEngine, DetectionStatus


class TestAlertDeduplicationAndSuppression(unittest.TestCase):
    """Test suite for Phase 2 Alert Deduplication and Suppression Engine."""

    def setUp(self):
        self.cooldown_seconds = 10  # 10 second cooldown for fast testing
        self.dedup = DeduplicationEngine(cooldown_seconds=self.cooldown_seconds)

        def mock_incident_creator(detection: Detection) -> Incident:
            inc = Incident(
                incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
                title=f"Incident for {detection.rule_id}",
                timestamp_start=detection.timestamp,
                timestamp_end=detection.timestamp,
                severity=detection.severity,
                risk_score=detection.risk_score,
                primary_user=detection.evidence.usernames[0] if detection.evidence.usernames else "unknown",
                primary_source_ip=detection.evidence.source_ips[0] if detection.evidence.source_ips else "127.0.0.1",
                detection_rules=[detection.rule_id],
                mitre_tactics=[detection.mitre_tactic] if detection.mitre_tactic else [],
                mitre_techniques=[detection.mitre_technique] if detection.mitre_technique else [],
            )
            return inc

        self.creator_fn = mock_incident_creator

    def _create_detection(
        self,
        rule_id: str = "SFTM-EXFIL-001",
        user: str = "sudhir",
        source_ip: str = "192.168.1.10",
        resource: str = "server-01.zip",
        risk_score: int = 75,
        timestamp: Optional[str] = None,
    ) -> Detection:
        ev = Evidence()
        ev.usernames.append(user)
        ev.source_ips.append(source_ip)
        ev.filenames.append(resource)

        return Detection(
            detection_id=str(uuid.uuid4()),
            timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
            rule_id=rule_id,
            rule_name=f"Rule {rule_id}",
            severity="high",
            category="exfiltration",
            message=f"Detection for {rule_id}",
            mitre_tactic="Exfiltration",
            mitre_technique="T1048.003",
            risk_score=risk_score,
            evidence=ev,
        )

    def test_1_first_detection_creates_new_incident(self):
        """Test 1: First detection generates a NEW incident."""
        det = self._create_detection(rule_id="SFTM-EXFIL-001", user="alice")
        status, inc = self.dedup.process_detection(det, self.creator_fn, event_time_epoch=1000.0)

        self.assertEqual(status, DetectionStatus.NEW)
        self.assertIsNotNone(inc.incident_id)
        self.assertIn("SFTM-EXFIL-001", inc.detection_rules)
        self.assertEqual(inc.primary_user, "alice")

    def test_2_duplicate_detection_updates_existing_incident(self):
        """Test 2: Duplicate detection within cooldown updates existing incident instead of creating spam."""
        det1 = self._create_detection(rule_id="SFTM-EXFIL-001", user="bob", source_ip="10.0.0.1", resource="doc.zip")
        status1, inc1 = self.dedup.process_detection(det1, self.creator_fn, event_time_epoch=1000.0)
        self.assertEqual(status1, DetectionStatus.NEW)
        initial_id = inc1.incident_id

        # Second detection with same fingerprint 2 seconds later (within cooldown)
        det2 = self._create_detection(rule_id="SFTM-EXFIL-001", user="bob", source_ip="10.0.0.1", resource="doc.zip")
        status2, inc2 = self.dedup.process_detection(det2, self.creator_fn, event_time_epoch=1002.0)

        self.assertEqual(status2, DetectionStatus.UPDATED)
        self.assertEqual(inc2.incident_id, initial_id)  # Same incident ID!
        self.assertGreaterEqual(inc2.risk_score, inc1.risk_score)
        self.assertEqual(len(inc2.timeline), 1)  # Timeline updated with recurring occurrence

    def test_3_cooldown_expiry_creates_new_incident(self):
        """Test 3: Detection arriving after cooldown expiry triggers a NEW incident."""
        det1 = self._create_detection(rule_id="SFTM-PATH-001", user="charlie")
        status1, inc1 = self.dedup.process_detection(det1, self.creator_fn, event_time_epoch=1000.0)
        self.assertEqual(status1, DetectionStatus.NEW)

        # Arrives 15 seconds later (beyond the 10 second cooldown)
        det2 = self._create_detection(rule_id="SFTM-PATH-001", user="charlie")
        status2, inc2 = self.dedup.process_detection(det2, self.creator_fn, event_time_epoch=1015.0)

        self.assertEqual(status2, DetectionStatus.NEW)
        self.assertNotEqual(inc1.incident_id, inc2.incident_id)  # Separate new incident created

    def test_4_different_users_create_separate_incidents(self):
        """Test 4: Detections for different users generate separate incidents."""
        det_user_a = self._create_detection(rule_id="SFTM-AUTH-001", user="user_alpha")
        det_user_b = self._create_detection(rule_id="SFTM-AUTH-001", user="user_beta")

        status_a, inc_a = self.dedup.process_detection(det_user_a, self.creator_fn, event_time_epoch=1000.0)
        status_b, inc_b = self.dedup.process_detection(det_user_b, self.creator_fn, event_time_epoch=1000.0)

        self.assertEqual(status_a, DetectionStatus.NEW)
        self.assertEqual(status_b, DetectionStatus.NEW)
        self.assertNotEqual(inc_a.incident_id, inc_b.incident_id)
        self.assertEqual(inc_a.primary_user, "user_alpha")
        self.assertEqual(inc_b.primary_user, "user_beta")

    def test_5_different_rules_create_separate_incidents(self):
        """Test 5: Detections for different rules generate separate fingerprints/incidents."""
        det_exfil = self._create_detection(rule_id="SFTM-EXFIL-001", user="operator")
        det_brute = self._create_detection(rule_id="SFTM-AUTH-001", user="operator")

        status_exfil, inc_exfil = self.dedup.process_detection(det_exfil, self.creator_fn, event_time_epoch=1000.0)
        status_brute, inc_brute = self.dedup.process_detection(det_brute, self.creator_fn, event_time_epoch=1000.0)

        self.assertEqual(status_exfil, DetectionStatus.NEW)
        self.assertEqual(status_brute, DetectionStatus.NEW)
        self.assertNotEqual(inc_exfil.incident_id, inc_brute.incident_id)


if __name__ == "__main__":
    unittest.main()
