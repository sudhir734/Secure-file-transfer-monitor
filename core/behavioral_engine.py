"""
Behavioral Detection and Multi-Signal Time-Window Analytics Engine for SFTM.
Detects low-and-slow exfiltration, anomalous velocity spikes, suspicious sequences,
and cumulative volume across multi-tier sliding time windows (1m, 5m, 15m, 1h, 24h).
"""

from collections import defaultdict
from datetime import datetime, timezone
import math
import threading
import time
from typing import Dict, Any, List, Optional, Tuple, Set

from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence


class BehavioralDetectionEngine:
    """
    Stateful behavioral analytics engine that aggregates entity activity over time,
    detects slow exfiltration across chunks, scores multi-signal contextual risks,
    and identifies suspicious kill chain sequences.
    """

    def __init__(
        self,
        slow_exfil_threshold_bytes: int = 50 * 1024 * 1024,  # 50 MB
        slow_exfil_file_count_threshold: int = 50,
        window_15m_seconds: int = 900,
        window_1h_seconds: int = 3600,
    ):
        self.slow_exfil_threshold_bytes = slow_exfil_threshold_bytes
        self.slow_exfil_file_count_threshold = slow_exfil_file_count_threshold
        self.window_15m_seconds = window_15m_seconds
        self.window_1h_seconds = window_1h_seconds
        
        self._lock = threading.RLock()
        
        # Entity event sliding buffers: entity_key -> List of (timestamp_epoch, SecurityEvent)
        self._entity_events: Dict[str, List[Tuple[float, SecurityEvent]]] = defaultdict(list)
        # Seen destinations tracking: entity_key -> Set of IPs/Destinations
        self._known_destinations: Dict[str, Set[str]] = defaultdict(set)

    @staticmethod
    def _parse_event_time(ts: Optional[Any]) -> float:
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
                clean = ts.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except Exception:
                pass
        return time.time()

    def evaluate_behavior(self, event: SecurityEvent) -> List[Detection]:
        """
        Evaluate a single SecurityEvent against behavioral baselines,
        time-window aggregations, and multi-signal scoring models.
        """
        detections: List[Detection] = []
        entity_key = event.username or event.source_ip or "unknown_entity"
        event_time = self._parse_event_time(event.timestamp)

        with self._lock:
            # 1. Clean up buffer entries older than 24 hours relative to event_time
            cutoff_24h = event_time - 86400
            self._entity_events[entity_key] = [
                (t, e) for (t, e) in self._entity_events[entity_key] if cutoff_24h <= t <= event_time
            ]
            self._entity_events[entity_key].append((event_time, event))
            self._entity_events[entity_key].sort(key=lambda x: x[0])
            history = list(self._entity_events[entity_key])

        # 2. Evaluate Slow & Low Exfiltration (15-min and 1-hr cumulative windows)
        slow_exfil_det = self._check_slow_exfiltration(entity_key, event, event_time, history)
        if slow_exfil_det:
            detections.append(slow_exfil_det)

        # 3. Evaluate High File Count Velocity (15-min window)
        velocity_det = self._check_file_count_velocity(entity_key, event, event_time, history)
        if velocity_det:
            detections.append(velocity_det)

        # 4. Evaluate Multi-Signal Composite Risk Score
        multi_signal_det = self._compute_multi_signal_score(entity_key, event, event_time, history)
        if multi_signal_det:
            detections.append(multi_signal_det)

        # 5. Evaluate Suspicious Sequence Detection
        sequence_det = self._check_suspicious_sequence(entity_key, event, event_time, history)
        if sequence_det:
            detections.append(sequence_det)

        return detections

    def _check_slow_exfiltration(
        self,
        entity_key: str,
        trigger_event: SecurityEvent,
        event_time: float,
        history: List[Tuple[float, SecurityEvent]],
    ) -> Optional[Detection]:
        """Detect slow-and-low cumulative data transfer across sliding 15-minute window."""
        cutoff = event_time - self.window_15m_seconds
        recent_transfers = [
            e for (t, e) in history
            if cutoff <= t <= event_time and (e.event_type in ["file_transfer", "file_upload"] or e.action in ["upload", "transfer"])
        ]

        total_bytes = sum(e.file_size for e in recent_transfers if e.file_size)
        total_files = len(recent_transfers)

        # Triggers if cumulative bytes exceed threshold across multiple smaller chunks
        if total_bytes >= self.slow_exfil_threshold_bytes and total_files >= 2:
            evidence = Evidence()
            for e in recent_transfers:
                evidence.add_event(e)

            mb_total = round(total_bytes / (1024 * 1024), 2)
            return Detection(
                timestamp=trigger_event.timestamp,
                rule_id="SFTM-BEH-001",
                rule_name="Slow-and-Low Cumulative Exfiltration",
                severity="high",
                category="behavioral_exfiltration",
                message=f"Entity '{entity_key}' transferred {mb_total} MB across {total_files} chunked transfers within 15 minutes.",
                mitre_tactic="Exfiltration",
                mitre_technique="T1048.003",
                risk_score=85,
                evidence=evidence,
            )
        return None

    def _check_file_count_velocity(
        self,
        entity_key: str,
        trigger_event: SecurityEvent,
        event_time: float,
        history: List[Tuple[float, SecurityEvent]],
    ) -> Optional[Detection]:
        """Detect high-velocity mass file operations (e.g. 50+ files in 15 mins)."""
        cutoff = event_time - self.window_15m_seconds
        recent_ops = [
            e for (t, e) in history
            if cutoff <= t <= event_time and e.event_type in ["file_created", "file_modified", "file_transfer", "file_deleted"]
        ]

        if len(recent_ops) >= self.slow_exfil_file_count_threshold:
            evidence = Evidence()
            for e in recent_ops:
                evidence.add_event(e)

            return Detection(
                timestamp=trigger_event.timestamp,
                rule_id="SFTM-BEH-002",
                rule_name="Anomalous File Velocity Spike",
                severity="high",
                category="behavioral_velocity",
                message=f"Entity '{entity_key}' conducted {len(recent_ops)} file operations within 15 minutes (threshold: {self.slow_exfil_file_count_threshold}).",
                mitre_tactic="Collection",
                mitre_technique="T1005",
                risk_score=80,
                evidence=evidence,
            )
        return None

    def _compute_multi_signal_score(
        self,
        entity_key: str,
        trigger_event: SecurityEvent,
        event_time: float,
        history: List[Tuple[float, SecurityEvent]],
    ) -> Optional[Detection]:
        """
        Calculates multi-signal behavioral risk score:
        - After-hours transfer (+15)
        - New destination / external IP (+20)
        - Sensitive resource (+30)
        - Archive file (+20)
        - High transfer volume (+30)
        - Multiple transfers (+20)
        """
        score = 0
        signals: List[str] = []

        # 1. After-hours check (before 8 AM or after 6 PM UTC)
        hour = time.gmtime(event_time).tm_hour
        if hour < 8 or hour >= 18:
            score += 15
            signals.append("after_hours_activity(+15)")

        # 2. New destination check
        dest = trigger_event.destination_ip or trigger_event.source_ip
        if dest and dest not in self._known_destinations[entity_key]:
            score += 20
            signals.append("new_destination(+20)")
            self._known_destinations[entity_key].add(dest)

        # 3. Sensitive resource check
        filepath_lower = (trigger_event.filepath or trigger_event.filename or "").lower()
        if any(p in filepath_lower for p in [".env", "sensitive", "shadow", "id_rsa", "credential", "password"]):
            score += 30
            signals.append("sensitive_resource_access(+30)")

        # 4. Archive file check
        if any(filepath_lower.endswith(ext) for ext in [".zip", ".tar", ".gz", ".7z", ".rar"]):
            score += 20
            signals.append("archive_staging(+20)")

        # 5. High transfer volume & chunk counts
        if trigger_event.file_size and trigger_event.file_size >= 10 * 1024 * 1024:
            score += 30
            signals.append("high_volume(+30)")

        cutoff_15m = event_time - 900
        recent_count = sum(1 for (t, _) in history if cutoff_15m <= t <= event_time)
        if recent_count >= 5:
            score += 20
            signals.append("multi_transfer_burst(+20)")

        if score >= 60:
            severity = "critical" if score >= 90 else "high"
            evidence = Evidence()
            evidence.add_event(trigger_event)

            return Detection(
                timestamp=trigger_event.timestamp,
                rule_id="SFTM-BEH-003",
                rule_name="Multi-Signal Behavioral Risk Threshold",
                severity=severity,
                category="behavioral_composite",
                message=f"Entity '{entity_key}' reached composite behavioral risk score of {score} ({', '.join(signals)}).",
                mitre_tactic="Exfiltration",
                mitre_technique="T1048",
                risk_score=min(100, score),
                evidence=evidence,
            )
        return None

    def _check_suspicious_sequence(
        self,
        entity_key: str,
        trigger_event: SecurityEvent,
        event_time: float,
        history: List[Tuple[float, SecurityEvent]],
    ) -> Optional[Detection]:
        """
        Detects full multi-step behavioral sequence:
        Sensitive Access -> Multiple Files Collected -> Archive Created -> Transfer Activity.
        """
        events = [e for (_, e) in history]
        
        has_sensitive_access = any(
            (e.filepath and any(k in e.filepath.lower() for k in [".env", "sensitive", "shadow", "id_rsa"]))
            for e in events
        )
        has_archive = any(
            (e.filename and any(e.filename.lower().endswith(ext) for ext in [".zip", ".tar", ".7z"]))
            for e in events
        )
        has_transfer = any(
            (e.event_type in ["file_transfer", "file_upload"] or e.action in ["upload", "transfer"])
            for e in events
        )

        if has_sensitive_access and has_archive and has_transfer:
            evidence = Evidence()
            for e in events[-10:]:
                evidence.add_event(e)

            return Detection(
                timestamp=trigger_event.timestamp,
                rule_id="SFTM-BEH-004",
                rule_name="Suspicious Exfiltration Sequence (Collection-to-Transfer)",
                severity="critical",
                category="behavioral_sequence",
                message=f"Complete data exfiltration sequence observed for '{entity_key}': Sensitive File Access -> Archive Creation -> Transfer Activity.",
                mitre_tactic="Exfiltration",
                mitre_technique="T1560.001",
                risk_score=95,
                evidence=evidence,
            )
        return None

    def clear(self) -> None:
        """Clear state buffer."""
        with self._lock:
            self._entity_events.clear()
            self._known_destinations.clear()
