"""
Cross-Protocol Correlation Engine for SFTM.
Correlates security telemetry across Filesystem, SFTP, FTP/FTPS, HTTPS/TLS, and Access Control
into unified multi-protocol incident dossiers with explainable evidence-based confidence scoring.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
import time
from typing import Dict, Any, List, Optional, Tuple, Set
import uuid

from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence
from models.incident import Incident, TimelineEntry


@dataclass
class CrossProtocolIncident:
    """Incident encapsulating multi-source security telemetry."""
    incident_id: str = field(default_factory=lambda: f"INC-XP-{uuid.uuid4().hex[:8].upper()}")
    title: str = "Cross-Protocol Security Incident"
    severity: str = "high"
    confidence: float = 75.0
    status: str = "OPEN"
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    related_events: List[str] = field(default_factory=list)
    related_users: List[str] = field(default_factory=list)
    related_ips: List[str] = field(default_factory=list)
    related_files: List[str] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    timeline: List[TimelineEntry] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": round(self.confidence, 1),
            "status": self.status,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "related_events": list(self.related_events),
            "related_users": list(self.related_users),
            "related_ips": list(self.related_ips),
            "related_files": list(self.related_files),
            "protocols": list(self.protocols),
            "techniques": list(self.techniques),
            "timeline": [t.to_dict() for t in self.timeline],
            "metadata": dict(self.metadata),
        }


class CrossProtocolCorrelationEngine:
    """
    Correlates events across disparate network protocols and local system sensors.
    """

    def __init__(self, correlation_window_seconds: int = 600):
        self.correlation_window_seconds = correlation_window_seconds
        self._lock = threading.RLock()
        
        # Buffer: entity_key -> List of (timestamp_epoch, SecurityEvent)
        self._entity_events: Dict[str, List[Tuple[float, SecurityEvent]]] = defaultdict(list)
        # Active incident map: entity_key -> CrossProtocolIncident
        self._active_incidents: Dict[str, CrossProtocolIncident] = {}

    @staticmethod
    def _parse_event_time(ts: Optional[Any]) -> float:
        if ts is None:
            return time.time()
        if isinstance(ts, (int, float)):
            return float(ts)
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                return ts.replace(tzinfo=timezone.utc).timestamp()
            return ts.timestamp()
        if isinstance(ts, str):
            try:
                clean = ts.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except Exception:
                pass
        return time.time()

    def process_event(self, event: SecurityEvent) -> Optional[CrossProtocolIncident]:
        """
        Ingest a SecurityEvent and evaluate cross-protocol correlation patterns.
        """
        entity_key = event.username or event.source_ip or "unknown_entity"
        event_time = self._parse_event_time(event.timestamp)

        with self._lock:
            # Clean expired events outside correlation window relative to event_time
            cutoff = event_time - self.correlation_window_seconds
            self._entity_events[entity_key] = [
                (t, e) for (t, e) in self._entity_events[entity_key] if cutoff <= t <= event_time
            ]
            self._entity_events[entity_key].append((event_time, event))
            self._entity_events[entity_key].sort(key=lambda x: x[0])
            history = list(self._entity_events[entity_key])

        # Evaluate cross-protocol kill chain
        return self._evaluate_cross_protocol(entity_key, history)

    def _evaluate_cross_protocol(
        self,
        entity_key: str,
        history: List[Tuple[float, SecurityEvent]],
    ) -> Optional[CrossProtocolIncident]:
        """
        Evaluates cross-protocol kill chain sequence:
        Sensitive Files Access (Filesystem/Access) -> Archive Creation (.zip) -> External Transfer (SFTP/FTP/HTTPS).
        """
        events = [e for (_, e) in history]
        
        protocols_seen = set()
        has_sensitive_access = False
        has_archive_creation = False
        has_external_transfer = False

        for e in events:
            if e.protocol:
                protocols_seen.add(e.protocol.upper())
            
            # Check sensitive access
            path_lower = (e.filepath or e.filename or "").lower()
            if any(k in path_lower for k in [".env", "sensitive", "shadow", "id_rsa", "password"]):
                has_sensitive_access = True

            # Check archive creation
            if any(path_lower.endswith(ext) for ext in [".zip", ".tar", ".gz", ".7z"]):
                has_archive_creation = True

            # Check external transfer
            if e.protocol and e.protocol.upper() in ["SFTP", "FTP", "HTTPS", "HTTP"] and \
               (e.event_type in ["file_transfer", "file_upload", "ftp.file.upload", "https.request", "sftp.file.upload"] or e.action in ["upload", "transfer"]):
                has_external_transfer = True

        # Multi-protocol trigger condition:
        # 1. At least 2 distinct protocols OR
        # 2. Sensitive access + Archive/Transfer sequence
        is_multi_protocol = len(protocols_seen) >= 2 or (has_sensitive_access and (has_archive_creation or has_external_transfer))
        
        if not is_multi_protocol:
            return None

        # Calculate explainable evidence-based confidence
        confidence = 40.0  # Base confidence
        if has_sensitive_access:
            confidence += 20.0  # Sensitive directory accessed (+20)
        if has_archive_creation:
            confidence += 30.0  # Archive file created (+30)
        if has_external_transfer:
            confidence += 40.0  # External transfer (+40)

        confidence = min(98.0, confidence)
        severity = "critical" if confidence >= 85.0 else "high"

        with self._lock:
            inc = self._active_incidents.get(entity_key)
            if not inc:
                inc = CrossProtocolIncident(
                    title=f"Cross-Protocol Data Exfiltration Incident ({' + '.join(sorted(protocols_seen))})",
                    severity=severity,
                    confidence=confidence,
                    first_seen=events[0].timestamp,
                    last_seen=events[-1].timestamp,
                )
                self._active_incidents[entity_key] = inc

            inc.confidence = confidence
            inc.severity = severity
            inc.last_seen = events[-1].timestamp
            inc.protocols = sorted(list(protocols_seen))

            # Compile entities and timeline
            inc.related_events = [e.event_id for e in events]
            inc.related_users = list(set(e.username for e in events if e.username))
            inc.related_ips = list(set(e.source_ip for e in events if e.source_ip))
            inc.related_files = list(set(e.filename for e in events if e.filename))

            timeline = []
            for e in events:
                entry = TimelineEntry(
                    timestamp=e.timestamp,
                    stage_name=f"{e.protocol} {e.action.capitalize()}",
                    description=f"{e.source}: {e.action} on {e.filename or e.resource}",
                    event_id=e.event_id,
                    event_type=e.event_type,
                    source=e.source,
                    user=e.username,
                    source_ip=e.source_ip,
                    resource=e.filepath or e.filename,
                )
                timeline.append(entry)
            inc.timeline = timeline

            return inc

    def clear(self) -> None:
        """Clear correlation engine state."""
        with self._lock:
            self._entity_events.clear()
            self._active_incidents.clear()
