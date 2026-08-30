"""
Detection Tuning & False Positive Management Engine for SFTM.
Tracks analyst alert dispositions, enforces expiring rule suppressions,
computes empirical detection quality metrics, and maintains rule version changelogs.
"""

from datetime import datetime, timezone
import threading
import time
from typing import Dict, Any, List, Optional, Tuple

from models.disposition import (
    AlertDisposition,
    AlertReviewRecord,
    RuleSuppression,
    RuleVersionRecord,
)


class DetectionTuningEngine:
    """
    Manages detection tuning, expiring suppressions, quality metrics, and rule versions.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._reviews: Dict[str, AlertReviewRecord] = {}  # alert_id -> AlertReviewRecord
        self._suppressions: Dict[str, RuleSuppression] = {}  # suppression_id -> RuleSuppression
        self._rule_versions: Dict[str, List[RuleVersionRecord]] = {}  # rule_id -> List of RuleVersionRecord

    def add_review(self, record: AlertReviewRecord) -> None:
        """Record analyst disposition and feedback for an alert."""
        with self._lock:
            self._reviews[record.alert_id] = record

    def add_suppression(self, suppression: RuleSuppression) -> None:
        """Register a controlled, expiring suppression."""
        with self._lock:
            self._suppressions[suppression.suppression_id] = suppression

    def is_suppressed(self, rule_id: str, entity: str, current_time_iso: Optional[str] = None) -> bool:
        """Check if an entity/rule combination is currently suppressed by an active exception."""
        norm_rule = rule_id.strip().upper()
        norm_entity = entity.strip().lower()

        with self._lock:
            for supp in self._suppressions.values():
                if supp.rule_id.strip().upper() == norm_rule and supp.entity.strip().lower() == norm_entity:
                    if supp.is_active(current_time_iso):
                        return True
        return False

    def record_rule_version(self, version_record: RuleVersionRecord) -> None:
        """Record an entry in the rule modification changelog."""
        with self._lock:
            if version_record.rule_id not in self._rule_versions:
                self._rule_versions[version_record.rule_id] = []
            self._rule_versions[version_record.rule_id].append(version_record)

    def get_quality_metrics(self, total_alerts_count: Optional[int] = None) -> Dict[str, Any]:
        """
        Calculate empirical detection quality metrics based on reviewed alerts.
        """
        with self._lock:
            reviews = list(self._reviews.values())

        investigated = len(reviews)
        tp_count = sum(1 for r in reviews if r.disposition == AlertDisposition.TRUE_POSITIVE.value)
        fp_count = sum(1 for r in reviews if r.disposition == AlertDisposition.FALSE_POSITIVE.value)
        benign_count = sum(1 for r in reviews if r.disposition in [AlertDisposition.BENIGN.value, AlertDisposition.EXPECTED_ACTIVITY.value])

        tp_rate = round((tp_count / investigated) * 100, 1) if investigated > 0 else 0.0
        fp_rate = round((fp_count / investigated) * 100, 1) if investigated > 0 else 0.0
        precision = round((tp_count / (tp_count + fp_count)) * 100, 1) if (tp_count + fp_count) > 0 else 0.0

        return {
            "total_alerts_observed": total_alerts_count if total_alerts_count is not None else investigated,
            "investigated_alerts": investigated,
            "true_positives": tp_count,
            "false_positives": fp_count,
            "benign_positives": benign_count,
            "true_positive_rate_pct": tp_rate,
            "false_positive_rate_pct": fp_rate,
            "detection_precision_pct": precision,
            "active_suppressions_count": sum(1 for s in self._suppressions.values() if s.is_active()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def clear(self) -> None:
        """Clear all active tuning records."""
        with self._lock:
            self._reviews.clear()
            self._suppressions.clear()
            self._rule_versions.clear()
