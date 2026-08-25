"""
Purple Team Data Models for SFTM.
Defines execution records, validation status, and detection coverage metrics.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Dict, Any, List, Optional
import uuid


@dataclass
class PurpleResult:
    """Represents the execution outcome of an adversary emulation scenario."""
    exercise_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str = "PURPLE-001"
    scenario_name: str = "Generic Emulation Scenario"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    mitre_technique: str = "T1048.003"
    mitre_tactic: str = "Exfiltration"
    expected_rule: str = "SFTM-EXFIL-001"
    expected_detections: int = 1
    observed_detections: int = 0
    detected: bool = False
    alert_severity: Optional[str] = None
    mitre_mapped: bool = False
    evidence_complete: bool = False
    result: str = "FAIL"  # PASS or FAIL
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
            "expected_detections": self.expected_detections,
            "observed_detections": self.observed_detections,
            "detected": self.detected,
            "alert_severity": self.alert_severity,
            "mitre_mapped": self.mitre_mapped,
            "evidence_complete": self.evidence_complete,
            "result": self.result,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PurpleResult":
        return cls(
            exercise_id=data.get("exercise_id", str(uuid.uuid4())),
            scenario_id=data.get("scenario_id", "PURPLE-001"),
            scenario_name=data.get("scenario_name", "Generic Emulation Scenario"),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            mitre_technique=data.get("mitre_technique", "T1048.003"),
            mitre_tactic=data.get("mitre_tactic", "Exfiltration"),
            expected_rule=data.get("expected_rule", "SFTM-EXFIL-001"),
            expected_detections=int(data.get("expected_detections", 1)),
            observed_detections=int(data.get("observed_detections", 0)),
            detected=bool(data.get("detected", False)),
            alert_severity=data.get("alert_severity"),
            mitre_mapped=bool(data.get("mitre_mapped", False)),
            evidence_complete=bool(data.get("evidence_complete", False)),
            result=data.get("result", "FAIL"),
            details=dict(data.get("details", {})),
        )


@dataclass
class PurpleReport:
    """Comprehensive summary of a Purple Team validation run."""
    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_scenarios: int = 0
    detected_count: int = 0
    passed_count: int = 0
    coverage_percentage: float = 0.0
    results: List[PurpleResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "timestamp": self.timestamp,
            "total_scenarios": self.total_scenarios,
            "detected_count": self.detected_count,
            "passed_count": self.passed_count,
            "coverage_percentage": self.coverage_percentage,
            "results": [r.to_dict() for r in self.results],
        }
