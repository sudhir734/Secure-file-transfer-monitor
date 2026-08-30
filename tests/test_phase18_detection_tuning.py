"""
Phase 18 Test Suite: Detection Tuning & False Positive Management.
Validates:
- Alert review records and disposition assignment (TRUE_POSITIVE, FALSE_POSITIVE, BENIGN)
- Expiring rule suppressions (Active exceptions suppress alerts, Expired exceptions do not)
- Real detection quality metrics calculations (TPR, FPR, Precision)
- Rule versioning changelogs.
"""

import unittest
from datetime import datetime, timezone
from models.disposition import (
    AlertDisposition,
    AlertReviewRecord,
    RuleSuppression,
    RuleVersionRecord,
)
from core.tuning_engine import DetectionTuningEngine


class TestPhase18DetectionTuning(unittest.TestCase):
    """Test suite for Phase 18 Detection Tuning and False Positive Management."""

    def setUp(self):
        self.tuning_engine = DetectionTuningEngine()

    def test_alert_dispositions_and_quality_metrics(self):
        """Test analyst review feedback and calculation of true/false positive rates."""
        # 10 True Positives
        for i in range(10):
            r = AlertReviewRecord(
                alert_id=f"alt_tp_{i}",
                rule_id="SFTM-EXFIL-001",
                disposition=AlertDisposition.TRUE_POSITIVE.value,
                analyst_notes="Confirmed unauthorized data exfiltration.",
            )
            self.tuning_engine.add_review(r)

        # 2 False Positives
        for i in range(2):
            r = AlertReviewRecord(
                alert_id=f"alt_fp_{i}",
                rule_id="SFTM-EXFIL-001",
                disposition=AlertDisposition.FALSE_POSITIVE.value,
                analyst_notes="Legitimate backup job.",
            )
            self.tuning_engine.add_review(r)

        metrics = self.tuning_engine.get_quality_metrics()

        self.assertEqual(metrics["investigated_alerts"], 12)
        self.assertEqual(metrics["true_positives"], 10)
        self.assertEqual(metrics["false_positives"], 2)
        # TPR = 10 / 12 = 83.3%
        self.assertEqual(metrics["true_positive_rate_pct"], 83.3)
        # FPR = 2 / 12 = 16.7%
        self.assertEqual(metrics["false_positive_rate_pct"], 16.7)
        # Precision = 10 / (10 + 2) = 83.3%
        self.assertEqual(metrics["detection_precision_pct"], 83.3)

    def test_expiring_suppression_active_vs_expired(self):
        """Test controlled suppressions work while active and expire safely."""
        # Active suppression until 2099
        active_supp = RuleSuppression(
            rule_id="SFTM-BULK-001",
            entity="backup_daemon",
            reason="Approved enterprise backup job",
            expiration="2099-01-01T00:00:00+00:00",
        )
        self.tuning_engine.add_suppression(active_supp)

        # Expired suppression in 2020
        expired_supp = RuleSuppression(
            rule_id="SFTM-AUTH-001",
            entity="dev_tester",
            reason="Temporary QA load test",
            expiration="2020-01-01T00:00:00+00:00",
        )
        self.tuning_engine.add_suppression(expired_supp)

        # 1. Active suppression should suppress
        self.assertTrue(self.tuning_engine.is_suppressed("SFTM-BULK-001", "backup_daemon"))
        # 2. Expired suppression should NOT suppress
        self.assertFalse(self.tuning_engine.is_suppressed("SFTM-AUTH-001", "dev_tester"))
        # 3. Non-existent entity should NOT suppress
        self.assertFalse(self.tuning_engine.is_suppressed("SFTM-BULK-001", "random_user"))

    def test_rule_versioning_changelog(self):
        """Test recording rule versioning changelogs."""
        v1 = RuleVersionRecord(
            rule_id="SFTM-EXFIL-001",
            version="1.0",
            change_reason="Initial baseline rule release",
        )
        v2 = RuleVersionRecord(
            rule_id="SFTM-EXFIL-001",
            version="1.1",
            change_reason="Added context filtering to exclude whitelisted backup service",
        )
        self.tuning_engine.record_rule_version(v1)
        self.tuning_engine.record_rule_version(v2)

        history = self.tuning_engine._rule_versions["SFTM-EXFIL-001"]
        self.assertEqual(len(history), 2)
        self.assertEqual(history[1].version, "1.1")


if __name__ == "__main__":
    unittest.main()
