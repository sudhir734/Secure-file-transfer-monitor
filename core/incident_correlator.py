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

    def get_active_incidents(self) -> List[str]:
        """Return list of active correlated incident IDs."""
        with self._lock:
            return list(self._active_incident_map.values())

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

    @staticmethod
    def compute_correlation_score(event_a: SecurityEvent, event_b: SecurityEvent) -> int:
        """
        Calculates correlation score between two security events based on multi-dimensional evidence:
        - Same Session: +50
        - Same User: +25
        - Same Source IP: +20
        - Same Resource: +15
        - Within 10 minutes: +20
        """
        score = 0
        if event_a.session_id and event_b.session_id and event_a.session_id == event_b.session_id:
            score += 50
        if event_a.username and event_b.username and event_a.username == event_b.username:
            score += 25
        if event_a.source_ip and event_b.source_ip and event_a.source_ip == event_b.source_ip:
            score += 20
        if (event_a.filename and event_b.filename and event_a.filename == event_b.filename) or \
           (event_a.filepath and event_b.filepath and event_a.filepath == event_b.filepath):
            score += 15
        
        # Check temporal proximity (within 10 minutes / 600s)
        try:
            t_a = IncidentCorrelator._parse_event_time(event_a.timestamp)
            t_b = IncidentCorrelator._parse_event_time(event_b.timestamp)
            if abs(t_a - t_b) <= 600:
                score += 20
        except Exception:
            pass

        return score

    def _evaluate_kill_chain(
        self,
        entity_key: str,
        history: List[Tuple[float, SecurityEvent, Optional[Detection]]],
    ) -> Optional[Incident]:
        """Evaluate if history contains multi-stage attack patterns and correlate using evidence scores."""
        events = [e for (_, e, _) in history]
        detections = [d for (_, _, d) in history if d is not None]

        # Stage classification
        has_failed_login = any(e.event_type in ["auth_failure", "auth_failed"] or e.status == "auth_failed" or (d and d.rule_id == "SFTM-AUTH-001") for (_, e, d) in history)
        has_success_login = any(e.event_type in ["auth_success", "access_login"] or e.action == "login" for (_, e, _) in history)
        has_restricted_discovery = any(
            (d is not None and d.rule_id == "SFTM-PATH-001") or 
            (e.filepath and any(p in e.filepath for p in [".env", "sensitive", "shadow", "id_rsa"]))
            for (_, e, d) in history
        )
        has_archive_staging = any(
            e.filename and any(e.filename.endswith(ext) for ext in [".zip", ".tar", ".gz", ".7z", ".rar"])
            for (_, e, _) in history
        )
        has_large_transfer = any(
            (d is not None and d.rule_id == "SFTM-EXFIL-001") or 
            (e.action in ["upload", "transfer"] and (e.file_size and e.file_size >= 10 * 1024 * 1024))
            for (_, e, d) in history
        )
        has_tampering = any(
            (d is not None and d.rule_id == "SFTM-INT-001") or (e.event_type == "integrity_check" and e.result == "failure")
            for (_, e, d) in history
        )

        # Pattern 1: Potential Data Exfiltration Kill Chain (Sensitive Discovery + Archive/Staging + Exfiltration)
        if has_restricted_discovery and (has_archive_staging or has_large_transfer):
            return self._build_incident(
                entity_key, history,
                title="Potential Multi-Stage Data Exfiltration",
                forced_severity="critical",
                forced_risk=95,
                confidence=92.0
            )

        # Pattern 2: Suspicious Account Access / Brute Force Escalation (Failed Logins + Success)
        if has_failed_login and has_success_login:
            return self._build_incident(
                entity_key, history,
                title="Suspicious Account Takeover and Unauthorized Access",
                forced_severity="high",
                forced_risk=85,
                confidence=88.0
            )

        # Multi-stage threshold
        stage_count = sum([
            1 if (has_failed_login or has_success_login) else 0,
            1 if has_restricted_discovery else 0,
            1 if has_archive_staging else 0,
            1 if has_large_transfer else 0,
            1 if has_tampering else 0,
            1 if len(detections) >= 2 else 0,
        ])

        if stage_count >= 2 or len(detections) >= 1:
            return self._build_incident(entity_key, history)

        return None

    def _build_incident(
        self,
        entity_key: str,
        history: List[Tuple[float, SecurityEvent, Optional[Detection]]],
        title: Optional[str] = None,
        forced_severity: Optional[str] = None,
        forced_risk: Optional[int] = None,
        confidence: float = 85.0,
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
        highest_severity = forced_severity or "medium"
        base_risk = forced_risk or 70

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
                if not forced_severity and severity_rank.get(detection.severity, 0) > severity_rank.get(highest_severity, 0):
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
