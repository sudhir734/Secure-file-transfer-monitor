"""
Alert Disposition, Detection Suppression, and Rule Versioning Models for SFTM.
Defines schemas for false positive management, analyst feedback, and controlled expiring suppressions.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Optional, Dict, Any, List
import uuid


class AlertDisposition(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BENIGN = "BENIGN"
    EXPECTED_ACTIVITY = "EXPECTED_ACTIVITY"
    UNRESOLVED = "UNRESOLVED"


@dataclass
class AlertReviewRecord:
    """Feedback record compiled during an analyst investigation."""
    review_id: str = field(default_factory=lambda: f"REV-{uuid.uuid4().hex[:8].upper()}")
    alert_id: str = ""
    rule_id: str = ""
    disposition: str = AlertDisposition.UNRESOLVED.value
    analyst_notes: str = ""
    reviewed_by: str = "analyst"
    reviewed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "review_id": self.review_id,
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "disposition": self.disposition,
            "analyst_notes": self.analyst_notes,
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at,
        }


@dataclass
class RuleSuppression:
    """Controlled, expiring suppression rule for expected business activity."""
    suppression_id: str = field(default_factory=lambda: f"SUP-{uuid.uuid4().hex[:8].upper()}")
    rule_id: str = ""
    entity: str = ""  # username, source_ip, or resource
    reason: str = "Approved operational activity"
    expiration: str = ""  # ISO-8601 UTC
    approved_by: str = "security_lead"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def is_active(self, current_time_iso: Optional[str] = None) -> bool:
        """Check if suppression is active and has not expired."""
        if not self.expiration:
            return True
        try:
            now_dt = datetime.fromisoformat(current_time_iso.replace("Z", "+00:00")) if current_time_iso else datetime.now(timezone.utc)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            exp_dt = datetime.fromisoformat(self.expiration.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            return now_dt <= exp_dt
        except Exception:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "suppression_id": self.suppression_id,
            "rule_id": self.rule_id,
            "entity": self.entity,
            "reason": self.reason,
            "expiration": self.expiration,
            "approved_by": self.approved_by,
            "created_at": self.created_at,
            "is_active": self.is_active(),
        }


@dataclass
class RuleVersionRecord:
    """Changelog record tracking detection rule tuning history."""
    rule_id: str
    version: str = "1.0"
    change_reason: str = "Initial baseline release"
    changed_by: str = "detection_engineer"
    changed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "version": self.version,
            "change_reason": self.change_reason,
            "changed_by": self.changed_by,
            "changed_at": self.changed_at,
        }
