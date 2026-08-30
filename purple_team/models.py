"""
Purple Team Data Models and Pipeline Lifecycle States for SFTM.
Defines execution records, validation evidence, pipeline lifecycle states, and granular coverage metrics.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Dict, Any, List, Optional
import uuid


class ScenarioState(str, Enum):
    """Explicit lifecycle states for Purple Team adversary emulation."""
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    TELEMETRY_OBSERVED = "TELEMETRY_OBSERVED"
    NORMALIZED = "NORMALIZED"
    DETECTED = "DETECTED"
    INCIDENT_CREATED = "INCIDENT_CREATED"
    FAILED = "FAILED"


@dataclass
class PurpleResult:
    """Represents the multi-stage validation outcome of an adversary emulation scenario."""
    exercise_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str = "PT-001"
    scenario_name: str = "Adversary Emulation Scenario"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    mitre_technique: str = "T1048.003"
    mitre_tactic: str = "Exfiltration"
    expected_rule: Optional[str] = "SFTM-EXFIL-001"
    expected_detection: bool = True
    expected_incident: bool = True
    
    # Granular pipeline tracking
    pipeline_state: str = ScenarioState.PENDING.value
    telemetry_observed: bool = False
    event_normalized: bool = False
    detection_triggered: bool = False
    incident_created: bool = False
    
    # Forensic Evidence
    generated_event_ids: List[str] = field(default_factory=list)
    detection_ids: List[str] = field(default_factory=list)
    incident_ids: List[str] = field(default_factory=list)
    
    alert_severity: Optional[str] = None
    mitre_mapped: bool = False
    evidence_complete: bool = False
    result: str = "FAIL"  # PASS or FAIL
    failure_reason: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exercise_id": self.exercise_id,
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "timestamp": self.timestamp,
            "mitre_technique": self.mitre_technique,
            "mitre_tactic": self.mitre_tactic,
            "expected_rule": self.expected_rule,
            "expected_detection": self.expected_detection,
            "expected_incident": self.expected_incident,
            "pipeline_state": self.pipeline_state,
            "telemetry_observed": self.telemetry_observed,
            "event_normalized": self.event_normalized,
            "detection_triggered": self.detection_triggered,
            "incident_created": self.incident_created,
            "generated_event_ids": list(self.generated_event_ids),
            "detection_ids": list(self.detection_ids),
            "incident_ids": list(self.incident_ids),
            "alert_severity": self.alert_severity,
            "mitre_mapped": self.mitre_mapped,
            "evidence_complete": self.evidence_complete,
            "result": self.result,
            "failure_reason": self.failure_reason,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PurpleResult":
        return cls(
            exercise_id=data.get("exercise_id", str(uuid.uuid4())),
            scenario_id=data.get("scenario_id", "PT-001"),
            scenario_name=data.get("scenario_name", "Adversary Emulation Scenario"),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            mitre_technique=data.get("mitre_technique", "T1048.003"),
            mitre_tactic=data.get("mitre_tactic", "Exfiltration"),
            expected_rule=data.get("expected_rule"),
            expected_detection=bool(data.get("expected_detection", True)),
            expected_incident=bool(data.get("expected_incident", True)),
            pipeline_state=data.get("pipeline_state", ScenarioState.PENDING.value),
            telemetry_observed=bool(data.get("telemetry_observed", False)),
            event_normalized=bool(data.get("event_normalized", False)),
            detection_triggered=bool(data.get("detection_triggered", False)),
            incident_created=bool(data.get("incident_created", False)),
            generated_event_ids=list(data.get("generated_event_ids", [])),
            detection_ids=list(data.get("detection_ids", [])),
            incident_ids=list(data.get("incident_ids", [])),
            alert_severity=data.get("alert_severity"),
            mitre_mapped=bool(data.get("mitre_mapped", False)),
            evidence_complete=bool(data.get("evidence_complete", False)),
            result=data.get("result", "FAIL"),
            failure_reason=data.get("failure_reason"),
            details=dict(data.get("details", {})),
        )


@dataclass
class PurpleReport:
    """Comprehensive summary of a Purple Team validation run with granular multi-stage metrics."""
    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_scenarios: int = 0
    passed_count: int = 0
    failed_count: int = 0
    
    # Multi-stage coverage percentages
    telemetry_coverage: float = 0.0
    normalization_coverage: float = 0.0
    detection_coverage: float = 0.0
    incident_coverage: float = 0.0
    overall_coverage: float = 0.0

    results: List[PurpleResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "timestamp": self.timestamp,
            "total_scenarios": self.total_scenarios,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "telemetry_coverage": self.telemetry_coverage,
            "normalization_coverage": self.normalization_coverage,
            "detection_coverage": self.detection_coverage,
            "incident_coverage": self.incident_coverage,
            "overall_coverage": self.overall_coverage,
            "results": [r.to_dict() for r in self.results],
        }
