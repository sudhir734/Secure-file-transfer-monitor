"""
Incident and Timeline Data Models for SFTM.
Provides structured schemas for multi-stage security incident investigation,
chronological timeline reconstruction, forensic evidence attribution, and case management.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Optional, Dict, Any, List
import uuid

from models.detection_rule import Evidence


class IncidentSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


@dataclass
class TimelineEntry:
    """Individual chronological stage/event within an incident timeline."""
    entry_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    stage_name: str = "Event Observation"  # e.g. "Initial Authentication", "Sensitive Discovery", "Archive Creation", "Exfiltration"
    description: str = ""
    event_id: Optional[str] = None
    event_type: str = "security_event"
    source: str = "system"
    user: Optional[str] = None
    process: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    resource: Optional[str] = None
    hash_value: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "stage_name": self.stage_name,
            "description": self.description,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "source": self.source,
            "user": self.user,
            "process": self.process,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "resource": self.resource,
            "hash_value": self.hash_value,
            "mitre_technique": self.mitre_technique,
            "mitre_tactic": self.mitre_tactic,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TimelineEntry":
        if not isinstance(data, dict):
            return cls()
        return cls(
            entry_id=data.get("entry_id", str(uuid.uuid4())),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            stage_name=data.get("stage_name", "Event Observation"),
            description=data.get("description", ""),
            event_id=data.get("event_id"),
            event_type=data.get("event_type", "security_event"),
            source=data.get("source", "system"),
            user=data.get("user"),
            process=data.get("process"),
            source_ip=data.get("source_ip"),
            destination_ip=data.get("destination_ip"),
            resource=data.get("resource"),
            hash_value=data.get("hash_value"),
            mitre_technique=data.get("mitre_technique"),
            mitre_tactic=data.get("mitre_tactic"),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass
class Incident:
    """Security Incident encapsulating correlated multi-stage adversary activity."""
    incident_id: str = field(default_factory=lambda: f"INC-{uuid.uuid4().hex[:8].upper()}")
    title: str = "Correlated Security Incident"
    timestamp_start: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    timestamp_end: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    severity: str = "high"
    status: str = "open"
    risk_score: int = 75
    confidence: float = 85.0
    primary_user: Optional[str] = None
    primary_source_ip: Optional[str] = None
    primary_destination_ip: Optional[str] = None
    users: List[str] = field(default_factory=list)
    source_ips: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    related_events: List[str] = field(default_factory=list)
    related_detections: List[str] = field(default_factory=list)
    detection_rules: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    timeline: List[TimelineEntry] = field(default_factory=list)
    evidence: Evidence = field(default_factory=Evidence)
    analyst_notes: str = ""
    conclusion: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def first_seen(self) -> str:
        return self.timestamp_start

    @property
    def last_seen(self) -> str:
        return self.timestamp_end

    @property
    def event_count(self) -> int:
        return len(self.related_events) or len(self.timeline)

    @property
    def detection_count(self) -> int:
        return len(self.related_detections) or len(self.detection_rules)

    def add_timeline_step(
        self,
        timestamp: str,
        stage_name: str,
        description: str,
        user: Optional[str] = None,
        source_ip: Optional[str] = None,
        resource: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
    ) -> None:
        """Helper to create and append a timeline step."""
        entry = TimelineEntry(
            timestamp=timestamp,
            stage_name=stage_name,
            description=description,
            user=user or self.primary_user,
            source_ip=source_ip or self.primary_source_ip,
            resource=resource,
            mitre_technique=mitre_technique,
            mitre_tactic=mitre_tactic,
        )
        self.add_timeline_entry(entry)

    def add_timeline_entry(self, entry: TimelineEntry) -> None:
        """Add a chronological entry and update incident time bounds."""
        self.timeline.append(entry)
        self.timeline.sort(key=lambda e: e.timestamp)
        if self.timeline:
            self.timestamp_start = self.timeline[0].timestamp
            self.timestamp_end = self.timeline[-1].timestamp
        if entry.user and entry.user not in self.users:
            self.users.append(entry.user)
        if entry.source_ip and entry.source_ip not in self.source_ips:
            self.source_ips.append(entry.source_ip)
        if entry.resource and entry.resource not in self.resources:
            self.resources.append(entry.resource)
        if entry.event_id and entry.event_id not in self.related_events:
            self.related_events.append(entry.event_id)
        if entry.mitre_tactic and entry.mitre_tactic not in self.mitre_tactics:
            self.mitre_tactics.append(entry.mitre_tactic)
        if entry.mitre_technique and entry.mitre_technique not in self.mitre_techniques:
            self.mitre_techniques.append(entry.mitre_technique)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "timestamp_start": self.timestamp_start,
            "timestamp_end": self.timestamp_end,
            "severity": self.severity,
            "status": self.status,
            "risk_score": self.risk_score,
            "primary_user": self.primary_user,
            "primary_source_ip": self.primary_source_ip,
            "primary_destination_ip": self.primary_destination_ip,
            "detection_rules": list(self.detection_rules),
            "mitre_tactics": list(self.mitre_tactics),
            "mitre_techniques": list(self.mitre_techniques),
            "timeline": [e.to_dict() for e in self.timeline],
            "evidence": self.evidence.to_dict() if isinstance(self.evidence, Evidence) else self.evidence,
            "analyst_notes": self.analyst_notes,
            "conclusion": self.conclusion,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Incident":
        if not isinstance(data, dict):
            return cls()
        
        timeline_raw = data.get("timeline", [])
        timeline_objs = [TimelineEntry.from_dict(t) for t in timeline_raw if isinstance(t, dict)]
        evidence_raw = data.get("evidence", {})
        evidence_obj = Evidence.from_dict(evidence_raw) if isinstance(evidence_raw, dict) else Evidence()

        return cls(
            incident_id=data.get("incident_id", f"INC-{uuid.uuid4().hex[:8].upper()}"),
            title=data.get("title", "Correlated Security Incident"),
            timestamp_start=data.get("timestamp_start", datetime.now(timezone.utc).isoformat()),
            timestamp_end=data.get("timestamp_end", datetime.now(timezone.utc).isoformat()),
            severity=data.get("severity", "high"),
            status=data.get("status", "open"),
            risk_score=int(data.get("risk_score", 75)),
            primary_user=data.get("primary_user"),
            primary_source_ip=data.get("primary_source_ip"),
            primary_destination_ip=data.get("primary_destination_ip"),
            detection_rules=list(data.get("detection_rules", [])),
            mitre_tactics=list(data.get("mitre_tactics", [])),
            mitre_techniques=list(data.get("mitre_techniques", [])),
            timeline=timeline_objs,
            evidence=evidence_obj,
            analyst_notes=data.get("analyst_notes", ""),
            conclusion=data.get("conclusion", ""),
            metadata=dict(data.get("metadata", {})),
        )

    def to_json(self, indent: Optional[int] = None) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_json(cls, json_str: str) -> "Incident":
        return cls.from_dict(json.loads(json_str))
