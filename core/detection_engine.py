"""
Detection Engine for Secure File Transfer Monitoring System (SFTM).
Provides stateful sliding-window event aggregation, threshold evaluation,
forensic evidence tracking, and MITRE ATT&CK technique mapping.
"""

from collections import defaultdict
from datetime import datetime, timezone
import json
import logging
import threading
import time
from typing import Optional, Callable, Dict, Any, List, Union, Tuple
import uuid

from config import Config
from database import Database
from logger import StructuredLogger
from models.detection_rule import DetectionRule, Detection, Evidence, AlertSeverity, AlertCategory
from models.security_event import SecurityEvent
from core.rules_catalog import get_default_rules
from threat_intel import ThreatIntel


class DetectionEngine:
    """
    Advanced stateful Detection Engine evaluating SecurityEvent streams against
    sliding time-window detection rules with forensic evidence collection.
    """

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: Optional[StructuredLogger] = None,
        load_default_rules: bool = True,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self._lock = threading.RLock()
        self._rules: List[DetectionRule] = []
        self._callbacks: List[Callable[[Detection], None]] = []
        
        # State buffer: (rule_id, group_key) -> List of (timestamp_epoch, SecurityEvent)
        self._windows: Dict[Tuple[str, str], List[Tuple[float, SecurityEvent]]] = defaultdict(list)

        if load_default_rules:
            restricted = getattr(config.fs_monitor, "restricted_paths", None) if hasattr(config, "fs_monitor") else None
            for rule in get_default_rules(restricted):
                self.register_rule(rule)

    def register_rule(self, rule: DetectionRule) -> None:
        """Register a new detection rule."""
        with self._lock:
            # Avoid duplicate rule_ids
            self._rules = [r for r in self._rules if r.rule_id != rule.rule_id]
            self._rules.append(rule)
            if self.logger:
                self.logger.debug(f"Registered detection rule: {rule.rule_id} ({rule.name})")

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a detection rule by ID."""
        with self._lock:
            initial = len(self._rules)
            self._rules = [r for r in self._rules if r.rule_id != rule_id]
            return len(self._rules) < initial

    def get_rules(self) -> List[DetectionRule]:
        """Get all registered detection rules."""
        with self._lock:
            return list(self._rules)

    def register_callback(self, callback: Callable[[Detection], None]) -> None:
        """Register a callback for generated detections."""
        with self._lock:
            if callback not in self._callbacks:
                self._callbacks.append(callback)

    @staticmethod
    def _parse_event_time(ts: Optional[Union[str, datetime, float, int]]) -> float:
        """
        Parse event timestamp into epoch seconds (UTC).
        Supports ISO-8601 strings, datetime objects, and epoch timestamps.
        """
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
                # Handle ISO 8601 Z or offset
                clean_ts = ts.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except Exception:
                pass
        return time.time()

    def evaluate(self, event_input: Union[SecurityEvent, Dict[str, Any]]) -> List[Detection]:
        """
        Evaluate a security event against all enabled detection rules.
        Uses the SecurityEvent's actual timestamp for stateful sliding-window calculation,
        correctly supporting log replay, out-of-order streams, and forensic time analysis.
        
        Accepts a SecurityEvent instance or dictionary.
        Returns a list of generated Detection objects.
        """
        # Convert dictionary to SecurityEvent if necessary
        if isinstance(event_input, dict):
            event = SecurityEvent.from_dict(event_input, validate=False)
        elif isinstance(event_input, SecurityEvent):
            event = event_input
        else:
            if hasattr(event_input, "to_dict"):
                event = SecurityEvent.from_dict(event_input.to_dict(), validate=False)
            else:
                return []

        detections_generated: List[Detection] = []
        event_time = self._parse_event_time(event.timestamp)

        with self._lock:
            rules_snapshot = list(self._rules)

        for rule in rules_snapshot:
            if not rule.enabled:
                continue

            # Extract grouping key (e.g. username, source_ip, filepath)
            group_key = self._extract_group_key(event, rule.group_by)
            state_key = (rule.rule_id, group_key)

            with self._lock:
                # 1. Clean up events outside rule's sliding time window relative to event_time
                cutoff = event_time - rule.time_window_seconds
                # Filter events that fall within [cutoff, event_time]
                valid_entries = [
                    (t, e) for (t, e) in self._windows[state_key]
                    if cutoff <= t <= event_time
                ]
                # Sort chronologically by event timestamp
                valid_entries.sort(key=lambda x: x[0])
                self._windows[state_key] = valid_entries
                current_window = [e for (t, e) in valid_entries]

            # 2. Evaluate condition
            matched = False
            try:
                matched = rule.condition(event, current_window)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Error evaluating rule {rule.rule_id} condition: {e}")
                continue

            if matched:
                detection = self._build_detection(rule, event, current_window, group_key, event_time)
                self._process_detection(detection)
                detections_generated.append(detection)

            # 3. Add current event to window buffer in chronological position
            with self._lock:
                self._windows[state_key].append((event_time, event))
                self._windows[state_key].sort(key=lambda x: x[0])

        return detections_generated

    def _extract_group_key(self, event: SecurityEvent, group_by: Optional[str]) -> str:
        """Extract the grouping string from event based on rule configuration."""
        if not group_by:
            return "global"
        val = getattr(event, group_by, None)
        if val is None and event.metadata:
            val = event.metadata.get(group_by)
        return str(val) if val is not None else "unknown"

    def _calculate_risk_score(self, rule: DetectionRule, event: SecurityEvent, evidence: Evidence) -> int:
        """Calculate a composite risk score (0-100) based on severity, intel, and evidence."""
        base_scores = {
            AlertSeverity.LOW: 25,
            AlertSeverity.MEDIUM: 50,
            AlertSeverity.HIGH: 75,
            AlertSeverity.CRITICAL: 90,
        }
        score = base_scores.get(rule.severity, 50)

        # Threat intel adjustment
        if event.filename and ThreatIntel.is_suspicious_file(event.filename):
            score += 15
        if event.process_name and ThreatIntel.is_suspicious_process(event.process_name):
            score += 15

        # Volume adjustment
        if evidence.total_bytes > 50 * 1024 * 1024:
            score += 10
        if len(evidence.event_ids) >= 10:
            score += 10

        return min(max(score, 0), 100)

    def _build_detection(
        self,
        rule: DetectionRule,
        trigger_event: SecurityEvent,
        window: List[SecurityEvent],
        group_value: str,
        event_time: Optional[float] = None,
    ) -> Detection:
        """Construct a Detection and compile all forensic evidence."""
        evidence = Evidence()
        
        # Add historical events from window and the triggering event
        for prev_event in window:
            evidence.add_event(prev_event)
        evidence.add_event(trigger_event)

        risk_score = self._calculate_risk_score(rule, trigger_event, evidence)

        # Template formatting safely
        template_params = {
            "rule_id": rule.rule_id,
            "rule_name": rule.name,
            "group_value": group_value,
            "username": trigger_event.username or "unknown",
            "source_ip": trigger_event.source_ip or "unknown",
            "filename": trigger_event.filename or "unknown",
            "filepath": trigger_event.filepath or "unknown",
            "protocol": trigger_event.protocol or "unknown",
            "process_name": trigger_event.process_name or "unknown",
            "timestamp": trigger_event.timestamp,
            "count": len(evidence.event_ids),
            "bytes": evidence.total_bytes,
            "error": trigger_event.metadata.get("validation_error") or trigger_event.metadata.get("error") or "error",
        }
        
        safe_params = defaultdict(str, template_params)
        try:
            message = rule.message_template.format_map(safe_params)
        except Exception:
            message = f"{rule.name} detected on {group_value}"

        detection = Detection(
            detection_id=str(uuid.uuid4()),
            timestamp=trigger_event.timestamp or datetime.now(timezone.utc).isoformat(),
            rule_id=rule.rule_id,
            rule_name=rule.name,
            severity=rule.severity.value if hasattr(rule.severity, "value") else str(rule.severity),
            category=rule.category.value if hasattr(rule.category, "value") else str(rule.category),
            message=message,
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            risk_score=risk_score,
            evidence=evidence,
            response_action=rule.response_action,
            metadata={
                "group_by": rule.group_by,
                "group_value": group_value,
                "threshold": rule.threshold,
                "window_seconds": rule.time_window_seconds,
            }
        )
        return detection

    def _process_detection(self, detection: Detection) -> None:
        """Persist detection to database and notify subscribers."""
        # 1. Add to SQLite database
        try:
            self.db.add_detection(detection)
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to persist detection {detection.detection_id}: {e}")

        # 2. Log structured alert
        if self.logger:
            self.logger.log_alert(
                severity=detection.severity,
                category=detection.category,
                message=f"[{detection.rule_id}] {detection.message}",
                rule_id=detection.rule_id,
                mitre_technique=detection.mitre_technique,
                risk_score=detection.risk_score,
            )

        # 3. Notify callbacks
        with self._lock:
            callbacks_snapshot = list(self._callbacks)

        for cb in callbacks_snapshot:
            try:
                cb(detection)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Error in detection callback: {e}")

    def clear_state(self) -> None:
        """Clear all in-memory sliding windows."""
        with self._lock:
            self._windows.clear()
