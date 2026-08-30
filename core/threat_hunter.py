"""
Threat Hunting & SOC Investigation Query Engine for SFTM.
Provides universal multi-field event searching, entity-centric profiling (User, IP, File),
chronological timeline reconstruction, investigation pivoting, and saved hunt execution.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import threading
import time
from typing import Dict, Any, List, Optional, Tuple, Set
import uuid

from config import Config
from database import Database
from models.security_event import SecurityEvent
from models.detection_rule import Detection
from models.incident import TimelineEntry


@dataclass
class HuntFilter:
    """Multi-parameter filter criteria for querying telemetry events."""
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    filename: Optional[str] = None
    file_hash: Optional[str] = None
    protocol: Optional[str] = None
    session_id: Optional[str] = None
    event_type: Optional[str] = None
    action: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    severity: Optional[str] = None
    limit: int = 100

    def matches(self, event: SecurityEvent) -> bool:
        """Evaluate if a SecurityEvent satisfies the filter criteria."""
        if self.username and (not event.username or self.username.lower() not in event.username.lower()):
            return False
        if self.source_ip and (not event.source_ip or self.source_ip not in event.source_ip):
            return False
        if self.destination_ip and (not event.destination_ip or self.destination_ip not in event.destination_ip):
            return False
        if self.filename and (not event.filename or self.filename.lower() not in event.filename.lower()):
            return False
        if self.file_hash and (event.hash_after != self.file_hash and event.hash_before != self.file_hash):
            return False
        if self.protocol and (not event.protocol or self.protocol.upper() != event.protocol.upper()):
            return False
        if self.session_id and (not event.session_id or self.session_id != event.session_id):
            return False
        if self.event_type and (not event.event_type or self.event_type.lower() != event.event_type.lower()):
            return False
        if self.action and (not event.action or self.action.lower() != event.action.lower()):
            return False
        if self.start_time and event.timestamp and event.timestamp < self.start_time:
            return False
        if self.end_time and event.timestamp and event.timestamp > self.end_time:
            return False
        return True


@dataclass
class EntityProfile:
    """Detailed profile compiled for an investigated entity (User, IP, File)."""
    entity_type: str  # USER, IP, FILE
    entity_value: str
    total_events: int = 0
    total_transfers: int = 0
    total_bytes: int = 0
    alerts_count: int = 0
    protocols: List[str] = field(default_factory=list)
    associated_entities: List[str] = field(default_factory=list)
    sensitive_files_accessed: List[str] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "entity_value": self.entity_value,
            "total_events": self.total_events,
            "total_transfers": self.total_transfers,
            "total_bytes": self.total_bytes,
            "alerts_count": self.alerts_count,
            "protocols": self.protocols,
            "associated_entities": self.associated_entities,
            "sensitive_files_accessed": self.sensitive_files_accessed,
            "timeline": self.timeline,
        }


@dataclass
class SavedHunt:
    """Reusable threat-hunting query definition."""
    hunt_id: str
    name: str
    description: str
    filter_criteria: HuntFilter
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ThreatHuntingEngine:
    """
    Threat hunting and investigation engine for ad-hoc queries, timeline hunting, and pivoting.
    """

    def __init__(self, db: Database, logger: Optional[Any] = None):
        self.db = db
        self.logger = logger
        self._lock = threading.RLock()
        self._saved_hunts: Dict[str, SavedHunt] = {}
        self._init_default_saved_hunts()

    def _init_default_saved_hunts(self) -> None:
        """Register default pre-built threat hunting templates."""
        self._saved_hunts["HUNT-SENSITIVE-EXFIL"] = SavedHunt(
            hunt_id="HUNT-SENSITIVE-EXFIL",
            name="Sensitive Files Transferred Externally",
            description="Hunt for sensitive files (.env, shadow, keys) transferred over SFTP, FTP, or HTTPS.",
            filter_criteria=HuntFilter(action="upload"),
        )
        self._saved_hunts["HUNT-BULK-ACTIVITY"] = SavedHunt(
            hunt_id="HUNT-BULK-ACTIVITY",
            name="High-Volume Transfer Activity",
            description="Hunt for transfers exceeding routine file sizes across all protocols.",
            filter_criteria=HuntFilter(event_type="file_transfer"),
        )

    def _fetch_security_events(self) -> List[SecurityEvent]:
        """Fetch and convert DB rows into canonical SecurityEvent objects."""
        raw_events = self.db.get_security_events(limit=5000)
        events = []
        for r in raw_events:
            if isinstance(r, SecurityEvent):
                events.append(r)
            elif isinstance(r, dict):
                try:
                    events.append(SecurityEvent.from_dict(r))
                except Exception:
                    pass
        return events

    def search_events(self, filters: HuntFilter) -> List[SecurityEvent]:
        """Query normalized telemetry store with multi-field search filters."""
        events = self._fetch_security_events()
        matches = []
        for e in events:
            if filters.matches(e):
                matches.append(e)
                if len(matches) >= filters.limit:
                    break
        return matches

    def hunt_user(self, username: str) -> EntityProfile:
        """Construct a comprehensive entity profile and chronological timeline for a user."""
        events = self._fetch_security_events()
        user_events = [e for e in events if e.username and e.username.lower() == username.lower()]
        user_events.sort(key=lambda x: x.timestamp or "")

        transfers = [e for e in user_events if e.action in ["upload", "download", "transfer"]]
        total_bytes = sum(e.file_size or 0 for e in transfers)
        protocols = sorted(list(set(e.protocol.upper() for e in user_events if e.protocol)))
        ips = sorted(list(set(e.source_ip for e in user_events if e.source_ip)))

        sensitive_files = []
        timeline = []
        for e in user_events:
            path_lower = (e.filepath or e.filename or "").lower()
            if any(k in path_lower for k in [".env", "sensitive", "shadow", "id_rsa", "password"]):
                sensitive_files.append(e.filename or e.filepath)
            timeline.append({
                "timestamp": e.timestamp,
                "protocol": e.protocol,
                "action": e.action,
                "resource": e.filepath or e.filename or e.resource,
                "source_ip": e.source_ip,
                "status": e.status,
            })

        return EntityProfile(
            entity_type="USER",
            entity_value=username,
            total_events=len(user_events),
            total_transfers=len(transfers),
            total_bytes=total_bytes,
            protocols=protocols,
            associated_entities=ips,
            sensitive_files_accessed=sorted(list(set(sensitive_files))),
            timeline=timeline,
        )

    def hunt_ip(self, source_ip: str) -> EntityProfile:
        """Construct an entity profile and activity timeline for a source IP address."""
        events = self._fetch_security_events()
        ip_events = [e for e in events if e.source_ip and source_ip in e.source_ip]
        ip_events.sort(key=lambda x: x.timestamp or "")

        transfers = [e for e in ip_events if e.action in ["upload", "download", "transfer"]]
        total_bytes = sum(e.file_size or 0 for e in transfers)
        protocols = sorted(list(set(e.protocol.upper() for e in ip_events if e.protocol)))
        users = sorted(list(set(e.username for e in ip_events if e.username)))

        timeline = [{
            "timestamp": e.timestamp,
            "user": e.username,
            "protocol": e.protocol,
            "action": e.action,
            "resource": e.filepath or e.filename or e.resource,
        } for e in ip_events]

        return EntityProfile(
            entity_type="IP",
            entity_value=source_ip,
            total_events=len(ip_events),
            total_transfers=len(transfers),
            total_bytes=total_bytes,
            protocols=protocols,
            associated_entities=users,
            timeline=timeline,
        )

    def hunt_file(self, filename: str) -> EntityProfile:
        """Construct an entity profile and access history for a specific file or artifact."""
        events = self._fetch_security_events()
        file_events = [
            e for e in events
            if (e.filename and filename.lower() in e.filename.lower()) or (e.filepath and filename.lower() in e.filepath.lower())
        ]
        file_events.sort(key=lambda x: x.timestamp or "")

        users = sorted(list(set(e.username for e in file_events if e.username)))
        protocols = sorted(list(set(e.protocol.upper() for e in file_events if e.protocol)))
        timeline = [{
            "timestamp": e.timestamp,
            "user": e.username,
            "action": e.action,
            "protocol": e.protocol,
            "hash_after": e.hash_after,
        } for e in file_events]

        return EntityProfile(
            entity_type="FILE",
            entity_value=filename,
            total_events=len(file_events),
            total_transfers=sum(1 for e in file_events if e.action in ["upload", "download", "transfer"]),
            protocols=protocols,
            associated_entities=users,
            timeline=timeline,
        )

    def pivot_investigation(self, entity_key: str, entity_type: str = "USER") -> Dict[str, Any]:
        """
        Execute an investigation pivot across related users, IPs, sessions, and files.
        """
        if entity_type.upper() == "USER":
            profile = self.hunt_user(entity_key)
        elif entity_type.upper() == "IP":
            profile = self.hunt_ip(entity_key)
        else:
            profile = self.hunt_file(entity_key)

        return {
            "pivot_entity": entity_key,
            "entity_type": entity_type.upper(),
            "profile": profile.to_dict(),
            "pivoted_at": datetime.now(timezone.utc).isoformat(),
        }

    def run_saved_hunt(self, hunt_id: str) -> Dict[str, Any]:
        """Execute a saved threat hunting query template."""
        hunt = self._saved_hunts.get(hunt_id)
        if not hunt:
            return {"error": f"Saved hunt '{hunt_id}' not found."}

        matches = self.search_events(hunt.filter_criteria)
        return {
            "hunt_id": hunt.hunt_id,
            "hunt_name": hunt.name,
            "description": hunt.description,
            "match_count": len(matches),
            "matches": [e.to_dict() for e in matches[:50]],
            "executed_at": datetime.now(timezone.utc).isoformat(),
        }
