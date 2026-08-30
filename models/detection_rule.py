"""
Detection Rule, Evidence, and Detection Data Models for SFTM.
Provides structured schemas for detection engineering, MITRE ATT&CK mapping, and forensic evidence tracking.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Optional, Dict, Any, List, Callable, Union
import uuid

from models.security_event import SecurityEvent


class AlertSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertCategory(Enum):
    TRANSFER_ANOMALY = "transfer_anomaly"
    SECURITY_VIOLATION = "security_violation"
    ENCRYPTION_ISSUE = "encryption_issue"
    INTEGRITY_FAILURE = "integrity_failure"
    ACCESS_VIOLATION = "access_violation"
    SYSTEM_ALERT = "system_alert"
    EXFILTRATION = "exfiltration"
    CREDENTIAL_ACCESS = "credential_access"
    DEFENSE_EVASION = "defense_evasion"
    DISCOVERY = "discovery"
    COLLECTION = "collection"
    INSECURE_PROTOCOL = "insecure_protocol"


@dataclass
class Evidence:
    """Forensic evidence container collected by detection rules."""
    event_ids: List[str] = field(default_factory=list)
    filenames: List[str] = field(default_factory=list)
    filepaths: List[str] = field(default_factory=list)
    total_bytes: int = 0
    source_ips: List[str] = field(default_factory=list)
    destination_ips: List[str] = field(default_factory=list)
    usernames: List[str] = field(default_factory=list)
    processes: List[str] = field(default_factory=list)
    hashes: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def add_event(self, event: SecurityEvent) -> None:
        """Add an event to the evidence bundle without duplicates."""
        if event.event_id and event.event_id not in self.event_ids:
            self.event_ids.append(event.event_id)
        if event.filename and event.filename not in self.filenames:
            self.filenames.append(event.filename)
        if event.filepath and event.filepath not in self.filepaths:
            self.filepaths.append(event.filepath)
        if event.file_size and isinstance(event.file_size, int) and event.file_size > 0:
            self.total_bytes += event.file_size
        if event.source_ip and event.source_ip not in self.source_ips:
            self.source_ips.append(event.source_ip)
        if event.destination_ip and event.destination_ip not in self.destination_ips:
            self.destination_ips.append(event.destination_ip)
        if event.username and event.username not in self.usernames:
            self.usernames.append(event.username)
        if event.process_name and event.process_name not in self.processes:
            self.processes.append(event.process_name)
        if event.hash_after and event.hash_after not in self.hashes:
            self.hashes.append(event.hash_after)
        if event.hash_before and event.hash_before not in self.hashes:
            self.hashes.append(event.hash_before)

    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary."""
        return {
            "event_ids": list(self.event_ids),
            "filenames": list(self.filenames),
            "filepaths": list(self.filepaths),
            "total_bytes": self.total_bytes,
            "source_ips": list(self.source_ips),
            "destination_ips": list(self.destination_ips),
            "usernames": list(self.usernames),
            "processes": list(self.processes),
            "hashes": list(self.hashes),
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Evidence":
        """Reconstruct Evidence from dictionary."""
        if not isinstance(data, dict):
            return cls()
        return cls(
            event_ids=list(data.get("event_ids", [])),
            filenames=list(data.get("filenames", [])),
            filepaths=list(data.get("filepaths", [])),
            total_bytes=int(data.get("total_bytes", 0)),
            source_ips=list(data.get("source_ips", [])),
            destination_ips=list(data.get("destination_ips", [])),
            usernames=list(data.get("usernames", [])),
            processes=list(data.get("processes", [])),
            hashes=list(data.get("hashes", [])),
            details=dict(data.get("details", {})),
        )


@dataclass
class Detection:
    """Security detection produced by DetectionEngine."""
    detection_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    rule_id: str = "SFTM-GEN-001"
    rule_name: str = "Generic Security Detection"
    severity: str = "medium"
    category: str = "security_violation"
    message: str = ""
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    risk_score: int = 50
    evidence: Evidence = field(default_factory=Evidence)
    response_action: str = "ALERT"
    acknowledged: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert Detection to dictionary."""
        return {
            "detection_id": self.detection_id,
            "timestamp": self.timestamp,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "risk_score": self.risk_score,
            "evidence": self.evidence.to_dict() if isinstance(self.evidence, Evidence) else self.evidence,
            "response_action": self.response_action,
            "acknowledged": self.acknowledged,
            "acknowledged_by": self.acknowledged_by,
            "acknowledged_at": self.acknowledged_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Detection":
        """Reconstruct Detection from dictionary."""
        evidence_raw = data.get("evidence", {})
        evidence_obj = Evidence.from_dict(evidence_raw) if isinstance(evidence_raw, dict) else Evidence()
        
        return cls(
            detection_id=data.get("detection_id", str(uuid.uuid4())),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            rule_id=data.get("rule_id", "SFTM-GEN-001"),
            rule_name=data.get("rule_name", "Generic Security Detection"),
            severity=data.get("severity", "medium"),
            category=data.get("category", "security_violation"),
            message=data.get("message", ""),
            mitre_tactic=data.get("mitre_tactic"),
            mitre_technique=data.get("mitre_technique"),
            risk_score=int(data.get("risk_score", 50)),
            evidence=evidence_obj,
            response_action=data.get("response_action", "ALERT"),
            acknowledged=bool(data.get("acknowledged", False)),
            acknowledged_by=data.get("acknowledged_by"),
            acknowledged_at=data.get("acknowledged_at"),
            metadata=dict(data.get("metadata", {})),
        )

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize Detection to JSON."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_json(cls, json_str: str) -> "Detection":
        """Deserialize Detection from JSON."""
        data = json.loads(json_str)
        return cls.from_dict(data)


@dataclass
class DetectionRule:
    """
    Detection Rule definition with threshold and sliding time-window support.
    """
    rule_id: str
    name: str
    description: str
    severity: AlertSeverity
    category: AlertCategory
    condition: Callable[[SecurityEvent, List[SecurityEvent]], bool]
    threshold: int = 1
    time_window_seconds: int = 60
    group_by: Optional[str] = "username"
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    response_action: str = "ALERT"
    message_template: str = "{rule_name}: Detected on {group_value}"
    enabled: bool = True
