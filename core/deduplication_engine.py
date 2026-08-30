"""
Alert Deduplication and Incident Suppression Engine for SFTM.
Prevents alert fatigue by fingerprinting incoming detections, enforcing cooldown windows,
and updating existing incidents rather than generating duplicate spam.
"""

from enum import Enum
import hashlib
from datetime import datetime, timezone
import threading
import time
from typing import Optional, Dict, Any, Tuple, List, Union

from models.detection_rule import Detection
from models.incident import Incident
from models.security_event import SecurityEvent


class DetectionStatus(str, Enum):
    """Lifecycle status for processed detections."""
    NEW = "new"
    UPDATED = "updated"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"


class DeduplicationEngine:
    """
    Stateful deduplication engine that groups repetitive detections
    into single cohesive incidents using cryptographic fingerprinting and cooldown windows.
    """

    def __init__(self, cooldown_seconds: int = 600):  # Default: 10 minutes
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.RLock()
        
        # State tracking: fingerprint -> {
        #   "incident_id": str,
        #   "first_seen": float,
        #   "last_seen": float,
        #   "detection_count": int,
        #   "incident": Incident
        # }
        self._active_incidents: Dict[str, Dict[str, Any]] = {}

    def compute_fingerprint(
        self,
        rule_id: str,
        user: Optional[str],
        source_ip: Optional[str],
        resource: Optional[str],
        timestamp_epoch: Optional[float] = None,
    ) -> str:
        """
        Create a deterministic SHA-256 fingerprint based on core threat dimensions:
        rule_id | user | source_ip | resource | time_bucket
        """
        ts = timestamp_epoch if timestamp_epoch is not None else time.time()
        time_bucket = int(ts // self.cooldown_seconds)
        
        norm_rule = str(rule_id or "unknown_rule").strip().upper()
        norm_user = str(user or "unknown_user").strip().lower()
        norm_ip = str(source_ip or "127.0.0.1").strip().lower()
        norm_resource = str(resource or "global").strip().lower()

        raw_key = f"{norm_rule}|{norm_user}|{norm_ip}|{norm_resource}|{time_bucket}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def process_detection(
        self,
        detection: Detection,
        incident_creator_fn,
        event_time_epoch: Optional[float] = None,
    ) -> Tuple[DetectionStatus, Incident]:
        """
        Process a Detection against active cooldown fingerprints.
        
        If duplicate within cooldown:
            Updates and aggregates existing Incident (Status: UPDATED)
        If new or after cooldown expiry:
            Creates a new Incident (Status: NEW)
        """
        now = event_time_epoch if event_time_epoch is not None else time.time()
        
        # Extract core dimensions
        user = detection.evidence.usernames[0] if detection.evidence.usernames else "unknown_user"
        source_ip = detection.evidence.source_ips[0] if detection.evidence.source_ips else "127.0.0.1"
        resource = detection.evidence.filenames[0] if detection.evidence.filenames else "global"
        
        fingerprint = self.compute_fingerprint(
            rule_id=detection.rule_id,
            user=user,
            source_ip=source_ip,
            resource=resource,
            timestamp_epoch=now,
        )

        with self._lock:
            # 1. Clean up expired cooldowns
            self._purge_expired(now)

            # 2. Check if active duplicate incident exists
            if fingerprint in self._active_incidents:
                entry = self._active_incidents[fingerprint]
                incident: Incident = entry["incident"]
                
                # Update existing incident state
                entry["last_seen"] = now
                entry["detection_count"] += 1
                
                incident.timestamp_end = detection.timestamp
                incident.risk_score = min(100, incident.risk_score + 5)
                
                # Append detection rule if not present
                if detection.rule_id not in incident.detection_rules:
                    incident.detection_rules.append(detection.rule_id)
                if detection.mitre_tactic and detection.mitre_tactic not in incident.mitre_tactics:
                    incident.mitre_tactics.append(detection.mitre_tactic)
                if detection.mitre_technique and detection.mitre_technique not in incident.mitre_techniques:
                    incident.mitre_techniques.append(detection.mitre_technique)

                # Add timeline step
                incident.add_timeline_step(
                    timestamp=detection.timestamp,
                    stage_name=f"Recurring Detection: {detection.rule_name}",
                    description=f"{detection.message} (Aggregated occurrence #{entry['detection_count']})",
                    user=user,
                    mitre_technique=detection.mitre_technique,
                )

                return DetectionStatus.UPDATED, incident

            # 3. First time detection -> CREATE NEW INCIDENT
            new_incident: Incident = incident_creator_fn(detection)
            self._active_incidents[fingerprint] = {
                "incident_id": new_incident.incident_id,
                "first_seen": now,
                "last_seen": now,
                "detection_count": 1,
                "incident": new_incident,
            }
            return DetectionStatus.NEW, new_incident

    def _purge_expired(self, current_time: float) -> None:
        """Purge entries older than the cooldown window."""
        expired = [
            fp for fp, entry in self._active_incidents.items()
            if (current_time - entry["last_seen"]) > self.cooldown_seconds
        ]
        for fp in expired:
            del self._active_incidents[fp]

    def clear(self) -> None:
        """Clear all active deduplication state."""
        with self._lock:
            self._active_incidents.clear()
