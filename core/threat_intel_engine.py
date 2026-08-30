"""
Threat Intelligence & Context Enrichment Engine for SFTM.
Performs context-aware IOC matching, confidence scoring, indicator expiry validation,
and eliminates false positives on dual-use administrative tools.
"""

from datetime import datetime, timezone
import threading
import time
from typing import Dict, Any, List, Optional, Tuple, Set

from models.indicator import ThreatIndicator, IndicatorType, ConfidenceLevel, IndicatorStatus
from models.security_event import SecurityEvent
from models.detection_rule import Detection, Evidence


class ThreatIntelEngine:
    """
    Context-aware threat intelligence enrichment engine.
    Correlates IOCs against telemetry, enforces expiration windows,
    and evaluates multi-factor environmental context before alerting.
    """

    def __init__(self):
        self._lock = threading.RLock()
        # Key: indicator_type:normalized_value -> ThreatIndicator
        self._indicators: Dict[str, ThreatIndicator] = {}

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """Register or update an IOC."""
        with self._lock:
            key = f"{indicator.indicator_type.lower()}:{indicator.value.strip().lower()}"
            self._indicators[key] = indicator

    def remove_indicator(self, indicator_type: str, value: str) -> None:
        """Remove or revoke an IOC."""
        with self._lock:
            key = f"{indicator_type.lower()}:{value.strip().lower()}"
            if key in self._indicators:
                del self._indicators[key]

    def match_event(self, event: SecurityEvent) -> List[ThreatIndicator]:
        """Match event attributes against active, non-expired threat intelligence."""
        matches: List[ThreatIndicator] = []
        now_iso = event.timestamp or datetime.now(timezone.utc).isoformat()

        # Candidates to check
        candidates = [
            (IndicatorType.IP.value, event.source_ip),
            (IndicatorType.IP.value, event.destination_ip),
            (IndicatorType.FILENAME.value, event.filename),
            (IndicatorType.PROCESS.value, event.process_name),
            (IndicatorType.FILE_HASH.value, event.hash_after),
            (IndicatorType.FILE_HASH.value, event.hash_before),
        ]

        with self._lock:
            for ind_type, val in candidates:
                if not val:
                    continue
                key = f"{ind_type.lower()}:{str(val).strip().lower()}"
                indicator = self._indicators.get(key)
                if indicator and indicator.is_valid(now_iso):
                    matches.append(indicator)

        return matches

    def evaluate_threat_context(self, event: SecurityEvent) -> Optional[Detection]:
        """
        Evaluate matched intelligence within behavioral and operational context.
        Applies context validation to prevent false positives on legitimate administrative tools.
        """
        matches = self.match_event(event)
        if not matches:
            return None

        # Check context dimensions
        has_high_confidence = any(m.confidence == ConfidenceLevel.HIGH.value for m in matches)
        has_sensitive_access = bool(
            event.filepath and any(p in event.filepath.lower() for p in [".env", "sensitive", "shadow", "id_rsa"])
        )
        has_external_transfer = bool(
            event.event_type in ["file_transfer", "file_upload"] or event.action in ["upload", "transfer"]
        )

        # Process context check: dual-use tools (e.g. powershell.exe, cmd.exe)
        process_matches = [m for m in matches if m.indicator_type == IndicatorType.PROCESS.value]
        if process_matches and not has_high_confidence and not (has_sensitive_access or has_external_transfer):
            # Legitimate administrative use without suspicious context -> SUPPRESS FALSE POSITIVE
            return None

        # Build Detection
        evidence = Evidence()
        evidence.add_event(event)
        for m in matches:
            evidence.threat_intel_matches.append(f"{m.indicator_type.upper()}:{m.value} ({m.description})")

        risk_score = 90 if (has_high_confidence or (has_sensitive_access and has_external_transfer)) else 70
        severity = "critical" if risk_score >= 90 else "high"

        return Detection(
            timestamp=event.timestamp,
            rule_id="SFTM-INTEL-002",
            rule_name="Context-Enriched Threat Intelligence Match",
            severity=severity,
            category="threat_intelligence",
            message=f"Context-validated Threat Intelligence match for entity '{event.username or event.source_ip}': {', '.join(evidence.threat_intel_matches)}",
            mitre_tactic="Execution",
            mitre_technique="T1059",
            risk_score=risk_score,
            evidence=evidence,
        )

    def clear(self) -> None:
        """Clear all active threat intelligence."""
        with self._lock:
            self._indicators.clear()
