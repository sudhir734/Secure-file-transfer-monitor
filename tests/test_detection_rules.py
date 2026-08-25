"""
Unit tests for DetectionRule, Detection, and Evidence models.
"""

import json
import os
import sys
import unittest
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from models.detection_rule import DetectionRule, Detection, Evidence, AlertSeverity, AlertCategory
from models.security_event import SecurityEvent
from core.rules_catalog import get_default_rules


class TestDetectionRulesAndModels(unittest.TestCase):
    """Test suite for Phase 2 detection models and rules catalog."""

    def test_evidence_accumulation(self):
        """Test Evidence bundle properly aggregates events, files, and bytes."""
        ev = Evidence()
        
        event1 = SecurityEvent(
            event_id="ev-1",
            filename="data1.csv",
            filepath="/data/data1.csv",
            file_size=1000,
            username="analyst1",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            process_name="curl.exe",
            hash_after="hash1",
        )
        event2 = SecurityEvent(
            event_id="ev-2",
            filename="data2.csv",
            filepath="/data/data2.csv",
            file_size=2000,
            username="analyst1",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            process_name="curl.exe",
            hash_after="hash2",
        )

        ev.add_event(event1)
        ev.add_event(event2)

        self.assertEqual(len(ev.event_ids), 2)
        self.assertEqual(ev.total_bytes, 3000)
        self.assertEqual(len(ev.filenames), 2)
        self.assertEqual(len(ev.hashes), 2)
        self.assertIn("analyst1", ev.usernames)

        # Verify dict serialization
        d = ev.to_dict()
        self.assertEqual(d["total_bytes"], 3000)
        reconstructed = Evidence.from_dict(d)
        self.assertEqual(reconstructed.total_bytes, 3000)
        self.assertEqual(reconstructed.event_ids, ["ev-1", "ev-2"])

    def test_detection_serialization(self):
        """Test Detection model serialization and deserialization."""
        evidence = Evidence(
            event_ids=["e1", "e2"],
            filenames=["leak.zip"],
            total_bytes=50000000,
            usernames=["malicious_actor"],
        )

        detection = Detection(
            detection_id="det-12345",
            timestamp=datetime.now(timezone.utc).isoformat(),
            rule_id="SFTM-EXFIL-001",
            rule_name="High-Volume Data Exfiltration",
            severity="high",
            category="exfiltration",
            message="Exfiltration detected for user malicious_actor",
            mitre_tactic="Exfiltration",
            mitre_technique="T1048.003",
            risk_score=85,
            evidence=evidence,
            response_action="ALERT",
        )

        d = detection.to_dict()
        self.assertEqual(d["rule_id"], "SFTM-EXFIL-001")
        self.assertEqual(d["mitre_technique"], "T1048.003")
        self.assertEqual(d["evidence"]["total_bytes"], 50000000)

        json_str = detection.to_json()
        self.assertIsInstance(json_str, str)

        reconstructed = Detection.from_json(json_str)
        self.assertEqual(reconstructed.detection_id, "det-12345")
        self.assertEqual(reconstructed.rule_id, "SFTM-EXFIL-001")
        self.assertEqual(reconstructed.mitre_tactic, "Exfiltration")
        self.assertEqual(reconstructed.evidence.total_bytes, 50000000)

    def test_rules_catalog_completeness(self):
        """Verify default rules catalog includes all expected security rules."""
        rules = get_default_rules()
        self.assertGreaterEqual(len(rules), 7)

        rule_ids = [r.rule_id for r in rules]
        self.assertIn("SFTM-EXFIL-001", rule_ids)
        self.assertIn("SFTM-PATH-001", rule_ids)
        self.assertIn("SFTM-INT-001", rule_ids)
        self.assertIn("SFTM-AUTH-001", rule_ids)
        self.assertIn("SFTM-TIME-001", rule_ids)
        self.assertIn("SFTM-INTEL-001", rule_ids)
        self.assertIn("SFTM-ENC-001", rule_ids)

        for rule in rules:
            self.assertTrue(rule.rule_id.startswith("SFTM-"))
            self.assertIsNotNone(rule.name)
            self.assertIsNotNone(rule.mitre_tactic)
            self.assertIsNotNone(rule.mitre_technique)
            self.assertTrue(rule.time_window_seconds > 0)
            self.assertTrue(rule.threshold > 0)


if __name__ == "__main__":
    unittest.main()
