"""
Behavioral Incident Correlation and Timeline Reconstruction Engine for SFTM.
Correlates multi-stage security events and detections into structured Incidents with complete forensic timelines.
"""

from collections import defaultdict
from datetime import datetime, timezone
import threading
import time
from typing import Optional, Dict, Any, List, Union, Tuple, Callable
import uuid

from config import Config
from database import Database
from logger import StructuredLogger
from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence
from models.incident import Incident, TimelineEntry


class IncidentCorrelator:
    """
    Stateful behavioral correlation engine that aggregates multi-stage telemetry
    into structured security incidents with chronological forensic timelines.
    """

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: Optional[StructuredLogger] = None,
        correlation_window_seconds: int = 1800,  # 30 minutes
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.correlation_window_seconds = correlation_window_seconds
        self._lock = threading.RLock()
        self._callbacks: List[Callable[[Incident], None]] = []

        # Session tracking buffer: entity_key (e.g. username or source_ip) -> List of (timestamp_epoch, SecurityEvent, Optional[Detection])
        self._entity_events: Dict[str, List[Tuple[float, SecurityEvent, Optional[Detection]]]] = defaultdict(list)
        # Active incident tracking: entity_key -> active incident_id
        self._active_incident_map: Dict[str, str] = {}

    def register_callback(self, callback: Callable[[Incident], None]) -> None:
        """Register a callback for generated incidents."""
        with self._lock:
            if callback not in self._callbacks:
                self._callbacks.append(callback)

    @staticmethod
    def _parse_event_time(ts: Optional[Union[str, datetime, float, int]]) -> float:
        """Parse event timestamp into epoch seconds (UTC)."""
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
                clean_ts = ts.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except Exception:
                pass
        return time.time()

    def process_event(
        self,
        event: SecurityEvent,
        detection: Optional[Detection] = None,
    ) -> Optional[Incident]:
        """
        Process a security event (and optional accompanying detection) through the correlation engine.
        Returns generated or updated Incident if correlation threshold is met.
        """
        entity_key = event.username or event.source_ip or "unknown_entity"
        event_time = self._parse_event_time(event.timestamp)

        with self._lock:
            # 1. Clean up expired events outside correlation window relative to event_time
            cutoff = event_time - self.correlation_window_seconds
            self._entity_events[entity_key] = [
                (t, e, d) for (t, e, d) in self._entity_events[entity_key] if cutoff <= t <= event_time
            ]
            self._entity_events[entity_key].append((event_time, event, detection))
            self._entity_events[entity_key].sort(key=lambda x: x[0])
            history = list(self._entity_events[entity_key])

        # 2. Evaluate multi-stage kill chains
        incident = self._evaluate_kill_chain(entity_key, history)
        if incident:
            self._persist_and_dispatch(incident)
            return incident

        return None

    def handle_event(self, event: SecurityEvent) -> Optional[Incident]:
        """EventBus subscriber alias for incoming SecurityEvents."""
        return self.process_event(event)

    def handle_detection(self, detection: Detection) -> Optional[Incident]:
        """DetectionEngine callback alias for incoming Detections."""
        return self.process_detection(detection)

    def process_detection(self, detection: Detection) -> Optional[Incident]:
        """Process a generated Detection directly."""
        # Synthesize a SecurityEvent wrapper if needed
        primary_user = detection.evidence.usernames[0] if detection.evidence.usernames else None
        primary_ip = detection.evidence.source_ips[0] if detection.evidence.source_ips else None
        event = SecurityEvent(
            timestamp=detection.timestamp,
            event_type=detection.category,
            source="detection_engine",
            action=detection.response_action,
            username=primary_user,
            source_ip=primary_ip,
            severity=detection.severity,
            metadata={"detection_id": detection.detection_id, "rule_id": detection.rule_id},
        )
        return self.process_event(event, detection=detection)

    def _evaluate_kill_chain(
        self,
        entity_key: str,
        history: List[Tuple[float, SecurityEvent, Optional[Detection]]],
    ) -> Optional[Incident]:
        """Evaluate if history contains multi-stage attack patterns."""
        events = [e for (_, e, _) in history]
        detections = [d for (_, _, d) in history if d is not None]

        # Stages checklist
        has_auth_or_login = any(e.action in ["login", "authenticate"] or "login" in e.event_type for e in events)
        has_discovery_or_restricted = any(
            (d is not None and d.rule_id == "SFTM-PATH-001") or e.action in ["read", "scan"] or (e.filepath and ".env" in e.filepath)
            for (_, e, d) in history
        )
        has_tampering = any(
            (d is not None and d.rule_id == "SFTM-INT-001") or (e.event_type == "integrity_check" and e.result == "failure")
            for (_, e, d) in history
        )
        has_exfiltration = any(
            (d is not None and d.rule_id == "SFTM-EXFIL-001") or (e.action in ["upload", "transfer"] and (e.destination_ip or (e.file_size and e.file_size > 10 * 1024 * 1024)))
            for (_, e, d) in history
        )
        has_intel_tool = any(d.rule_id == "SFTM-INTEL-001" for d in detections)

        stage_count = sum([
            1 if has_auth_or_login else 0,
            1 if has_discovery_or_restricted else 0,
            1 if has_intel_tool else 0,
            1 if has_tampering else 0,
            1 if has_exfiltration else 0,
            1 if len(detections) >= 2 else 0,
        ])

        # If 2 or more distinct stages or 2+ detections observed for the entity, generate an Incident
        if stage_count >= 2 or len(detections) >= 2:
            return self._build_incident(entity_key, history)

        return None

    def _build_incident(
        self,
        entity_key: str,
        history: List[Tuple[float, SecurityEvent, Optional[Detection]]],
    ) -> Incident:
        """Reconstruct chronological timeline and compile forensic evidence."""
        with self._lock:
            existing_id = self._active_incident_map.get(entity_key)
            incident_id = existing_id or f"INC-{uuid.uuid4().hex[:8].upper()}"
            self._active_incident_map[entity_key] = incident_id

        timeline: List[TimelineEntry] = []
        evidence = Evidence()
        rules_triggered = set()
        tactics = set()
        techniques = set()
        highest_severity = "medium"
        base_risk = 70

        severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

        for _, event, detection in history:
            evidence.add_event(event)
            stage_name = self._classify_stage_name(event, detection)
            
            entry = TimelineEntry(
                entry_id=str(uuid.uuid4()),
                timestamp=event.timestamp,
                stage_name=stage_name,
                description=f"{stage_name}: {event.action} on {event.filename or event.resource or event.filepath or 'target'}",
                event_id=event.event_id,
                event_type=event.event_type,
                source=event.source,
                user=event.username,
                process=event.process_name,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                resource=event.filepath or event.resource,
                hash_value=event.hash_after or event.hash_before,
                mitre_technique=detection.mitre_technique if detection else None,
                mitre_tactic=detection.mitre_tactic if detection else None,
            )
            timeline.append(entry)

            if detection:
                rules_triggered.add(detection.rule_id)
                if detection.mitre_tactic:
                    tactics.add(detection.mitre_tactic)
                if detection.mitre_technique:
                    techniques.add(detection.mitre_technique)
                if severity_rank.get(detection.severity, 0) > severity_rank.get(highest_severity, 0):
                    highest_severity = detection.severity
                base_risk = max(base_risk, detection.risk_score)

        timeline.sort(key=lambda e: e.timestamp)
        first_ts = timeline[0].timestamp if timeline else datetime.now(timezone.utc).isoformat()
        last_ts = timeline[-1].timestamp if timeline else datetime.now(timezone.utc).isoformat()

        # Extract primary entity info
        primary_user = next((e.user for e in timeline if e.user), None)
        primary_src = next((e.source_ip for e in timeline if e.source_ip), None)
        primary_dst = next((e.destination_ip for e in timeline if e.destination_ip), None)

        title = f"Multi-Stage Security Incident: {entity_key} ({len(rules_triggered)} rules / {len(timeline)} events)"

        incident = Incident(
            incident_id=incident_id,
            title=title,
            timestamp_start=first_ts,
            timestamp_end=last_ts,
            severity=highest_severity,
            status="open",
            risk_score=min(base_risk + len(timeline) * 2, 100),
            primary_user=primary_user,
            primary_source_ip=primary_src,
            primary_destination_ip=primary_dst,
            detection_rules=list(rules_triggered),
            mitre_tactics=list(tactics),
            mitre_techniques=list(techniques),
            timeline=timeline,
            evidence=evidence,
            analyst_notes=f"Correlated {len(timeline)} sequential operations across {len(tactics)} MITRE tactics.",
            conclusion=f"Confirmed multi-stage security incident attributed to entity '{entity_key}'.",
            metadata={"entity_key": entity_key, "event_count": len(timeline)},
        )
        return incident

    def _classify_stage_name(self, event: SecurityEvent, detection: Optional[Detection]) -> str:
        """Classify chronological attack stage."""
        if detection:
            if detection.mitre_tactic:
                return f"{detection.mitre_tactic} Stage"
            return f"Detection: {detection.rule_id}"
        if event.action in ["login", "authenticate"] or "login" in event.event_type:
            return "Initial Authentication"
        if event.action in ["read", "scan"] or (event.filepath and ".env" in event.filepath):
            return "Sensitive File Discovery"
        if event.action in ["create", "modify"] and event.filename and any(event.filename.endswith(ext) for ext in [".zip", ".tar.gz", ".7z"]):
            return "Data Staging & Archiving"
        if event.action in ["upload", "transfer"]:
            return "Exfiltration Transfer"
        return f"{event.source.capitalize()} Activity"

    def _persist_and_dispatch(self, incident: Incident) -> None:
        """Save incident to database and notify registered subscribers."""
        try:
            self.db.add_incident(incident)
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to persist incident {incident.incident_id}: {e}")

        if self.logger:
            self.logger.critical(
                f"CORRELATED INCIDENT [{incident.incident_id}] Severity: {incident.severity.upper()} | "
                f"Risk: {incident.risk_score} | User: {incident.primary_user} | Events: {len(incident.timeline)}"
            )

        with self._lock:
            callbacks_snapshot = list(self._callbacks)

        for cb in callbacks_snapshot:
            try:
                cb(incident)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Error in incident callback: {e}")

    def clear_state(self) -> None:
        """Clear all active correlation buffers."""
        with self._lock:
            self._entity_events.clear()
            self._active_incident_map.clear()
