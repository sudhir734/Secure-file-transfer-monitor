"""
Threat Intelligence Indicator Data Model for SFTM.
Defines threat indicators, confidence ratings, and validity lifecycles.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Optional, Dict, Any, List
import uuid


class IndicatorType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"
    PROCESS = "process"
    FILENAME = "filename"
    PATTERN = "pattern"


class ConfidenceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class IndicatorStatus(str, Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass
class ThreatIndicator:
    """Represents a discrete Threat Intelligence Indicator of Compromise (IOC)."""
    indicator_id: str = field(default_factory=lambda: f"IOC-{uuid.uuid4().hex[:8].upper()}")
    indicator_type: str = IndicatorType.IP.value
    value: str = ""
    source: str = "local_feed"
    confidence: str = ConfidenceLevel.HIGH.value
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expiry: Optional[str] = None
    status: str = IndicatorStatus.ACTIVE.value
    description: str = "Threat Indicator"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_valid(self, current_time_iso: Optional[str] = None) -> bool:
        """Check if indicator is active and not past its expiration date."""
        if self.status != IndicatorStatus.ACTIVE.value:
            return False

        if self.expiry:
            try:
                now_dt = datetime.fromisoformat(current_time_iso.replace("Z", "+00:00")) if current_time_iso else datetime.now(timezone.utc)
                if now_dt.tzinfo is None:
                    now_dt = now_dt.replace(tzinfo=timezone.utc)
                exp_dt = datetime.fromisoformat(self.expiry.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    return False
            except Exception:
                pass
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator_id": self.indicator_id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "source": self.source,
            "confidence": self.confidence,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "expiry": self.expiry,
            "status": self.status,
            "description": self.description,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ThreatIndicator":
        return cls(
            indicator_id=data.get("indicator_id", f"IOC-{uuid.uuid4().hex[:8].upper()}"),
            indicator_type=data.get("indicator_type", IndicatorType.IP.value),
            value=data.get("value", ""),
            source=data.get("source", "local_feed"),
            confidence=data.get("confidence", ConfidenceLevel.HIGH.value),
            first_seen=data.get("first_seen", datetime.now(timezone.utc).isoformat()),
            last_seen=data.get("last_seen", datetime.now(timezone.utc).isoformat()),
            expiry=data.get("expiry"),
            status=data.get("status", IndicatorStatus.ACTIVE.value),
            description=data.get("description", "Threat Indicator"),
            metadata=dict(data.get("metadata", {})),
        )
