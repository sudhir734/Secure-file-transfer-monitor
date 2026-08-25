"""
Base Class for Purple Team Adversary Emulation Scenarios.
Enforces isolated test execution, telemetry production, and validation contracts.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional

from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.detection_rule import Detection
from purple_team.models import PurpleResult


class PurpleScenario(ABC):
    """
    Abstract base class for all Purple Team adversary emulation scenarios.
    
    Operates strictly within an isolated laboratory directory.
    """

    scenario_id: str = "PURPLE-000"
    name: str = "Abstract Scenario"
    description: str = "Base scenario description"
    mitre_tactic: str = "Generic Tactic"
    mitre_technique: str = "T0000"
    expected_rule_id: str = "SFTM-GEN-001"
    expected_severity: str = "high"

    def setup(self, lab_dir: str) -> None:
        """Prepare mock files, directories, or environment configurations in lab sandbox."""
        pass

    @abstractmethod
    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        """
        Execute the controlled adversary emulation action.
        
        Must feed actual telemetry into the EventBus or DetectionEngine.
        """
        pass

    def validate(
        self,
        observed_detections: List[Detection],
        context: Optional[Dict[str, Any]] = None,
    ) -> PurpleResult:
        """
        Validate whether the expected detection was generated with correct signatures.
        """
        # Find matching detections for this scenario's expected rule
        matching = [d for d in observed_detections if d.rule_id == self.expected_rule_id]
        detected = len(matching) > 0

        severity_match = False
        mitre_mapped = False
        evidence_complete = False
        primary_det = matching[0] if matching else None

        if primary_det:
            severity_match = primary_det.severity.lower() == self.expected_severity.lower()
            mitre_mapped = (
                primary_det.mitre_technique == self.mitre_technique
                and primary_det.mitre_tactic == self.mitre_tactic
            )
            # Evidence completeness: check event IDs, filenames, or usernames are recorded
            if primary_det.evidence:
                ev = primary_det.evidence
                evidence_complete = bool(ev.event_ids or ev.filenames or ev.usernames or ev.source_ips)

        passed = detected and mitre_mapped and evidence_complete

        return PurpleResult(
            scenario_id=self.scenario_id,
            scenario_name=self.name,
            mitre_technique=self.mitre_technique,
            mitre_tactic=self.mitre_tactic,
            expected_rule=self.expected_rule_id,
            expected_detections=1,
            observed_detections=len(matching),
            detected=detected,
            alert_severity=primary_det.severity if primary_det else None,
            mitre_mapped=mitre_mapped,
            evidence_complete=evidence_complete,
            result="PASS" if passed else "FAIL",
            details={
                "matching_detections_count": len(matching),
                "severity_match": severity_match,
                "evidence_summary": primary_det.evidence.to_dict() if (primary_det and primary_det.evidence) else {},
            },
        )

    def cleanup(self, lab_dir: str) -> None:
        """Clean up scenario-specific files within lab sandbox."""
        pass
