"""
Evidence-Based MITRE ATT&CK Detection Coverage Matrix Engine for SFTM.
Maps adversary techniques to real detection rules, telemetry sensors, and Purple Team validations.
Tracks explicit coverage states: NOT_IMPLEMENTED, IMPLEMENTED, TESTED, VALIDATED, FAILED.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Dict, Any, List, Optional


class CoverageState(str, Enum):
    """Explicit evidence-based lifecycle states for MITRE ATT&CK coverage."""
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VALIDATED = "VALIDATED"
    FAILED = "FAILED"


@dataclass
class MitreTechnique:
    """Represents a standardized MITRE ATT&CK technique or sub-technique."""
    technique_id: str
    name: str
    tactic: str
    description: str
    data_sources: List[str] = field(default_factory=list)
    detection_guidance: str = ""
    associated_rule_id: Optional[str] = None
    associated_rule_name: Optional[str] = None
    associated_scenario_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "description": self.description,
            "data_sources": list(self.data_sources),
            "detection_guidance": self.detection_guidance,
            "associated_rule_id": self.associated_rule_id,
            "associated_rule_name": self.associated_rule_name,
            "associated_scenario_id": self.associated_scenario_id,
        }


@dataclass
class TechniqueCoverageRecord:
    """Represents an evidence-backed coverage mapping for a specific MITRE technique."""
    technique_id: str
    technique_name: str
    tactic: str
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    telemetry_sources: List[str] = field(default_factory=list)
    purple_scenario_id: Optional[str] = None
    validation_status: str = CoverageState.NOT_IMPLEMENTED.value
    last_validated: Optional[str] = None
    evidence_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "telemetry_sources": list(self.telemetry_sources),
            "purple_scenario_id": self.purple_scenario_id,
            "validation_status": self.validation_status,
            "last_validated": self.last_validated,
            "evidence_summary": self.evidence_summary,
        }


class MitreMatrix:
    """
    Evidence-backed MITRE ATT&CK matrix repository and coverage evaluator.
    Strictly verifies: Telemetry Sensor -> Detection Rule -> Scenario -> Empirical Validation.
    """

    TACTICS = [
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Collection",
        "Exfiltration",
        "Impact",
    ]

    TECHNIQUES: Dict[str, MitreTechnique] = {
        "T1083": MitreTechnique(
            technique_id="T1083",
            name="File and Directory Discovery",
            tactic="Discovery",
            description="Adversaries may enumerate sensitive configuration and credential files.",
            data_sources=["File: File Access", "Filesystem Sensor"],
            associated_rule_id="SFTM-PATH-001",
            associated_rule_name="Restricted Path & Secret Discovery",
            associated_scenario_id="PT-004",
        ),
        "T1110.001": MitreTechnique(
            technique_id="T1110.001",
            name="Password Guessing / Brute Force",
            tactic="Credential Access",
            description="Adversaries may iterate through passwords on network services.",
            data_sources=["User Account: Authentication Log", "SFTP Sensor"],
            associated_rule_id="SFTM-AUTH-001",
            associated_rule_name="Repeated Authentication Failures",
            associated_scenario_id="PT-003",
        ),
        "T1048.003": MitreTechnique(
            technique_id="T1048.003",
            name="Exfiltration Over Alternative Protocol (SFTP/FTP)",
            tactic="Exfiltration",
            description="Adversaries may exfiltrate sensitive data over network file transfer protocols.",
            data_sources=["Network Traffic: Flow", "SFTP Sensor", "FTP Sensor"],
            associated_rule_id="SFTM-EXFIL-001",
            associated_rule_name="Mass Data Exfiltration Burst",
            associated_scenario_id="PT-002",
        ),
        "T1560.001": MitreTechnique(
            technique_id="T1560.001",
            name="Archive Collected Data",
            tactic="Collection",
            description="Adversaries may compress or encrypt data into archive files prior to exfiltration.",
            data_sources=["File: File Creation", "Filesystem Sensor"],
            associated_rule_id="SFTM-ARCH-001",
            associated_rule_name="Large Archive File Creation",
            associated_scenario_id="PT-005",
        ),
        "T1565.001": MitreTechnique(
            technique_id="T1565.001",
            name="Stored Data Manipulation / Tampering",
            tactic="Impact",
            description="Adversaries may insert, delete, or manipulate data to impact integrity.",
            data_sources=["File: File Modification", "Integrity Checker"],
            associated_rule_id="SFTM-INT-001",
            associated_rule_name="Cryptographic Hash Integrity Mismatch",
            associated_scenario_id="PT-006",
        ),
        "T1059": MitreTechnique(
            technique_id="T1059",
            name="Command and Scripting Interpreter",
            tactic="Execution",
            description="Adversaries may abuse interpreters to execute malicious commands.",
            data_sources=["Process: Process Creation", "Threat Intel Engine"],
            associated_rule_id="SFTM-INTEL-002",
            associated_rule_name="Context-Enriched Threat Intelligence Match",
            associated_scenario_id="PT-TI-001",
        ),
    }

    @classmethod
    def evaluate_coverage(cls, purple_results: Optional[List[Any]] = None) -> Dict[str, Any]:
        """
        Evaluate honest evidence-backed coverage matrix across all mapped techniques.
        """
        results_map = {}
        if purple_results:
            for r in purple_results:
                tech = getattr(r, "mitre_technique", None)
                if tech:
                    results_map[tech] = r

        records: List[TechniqueCoverageRecord] = []
        implemented_count = 0
        tested_count = 0
        validated_count = 0
        failed_count = 0

        for tech_id, tech in cls.TECHNIQUES.items():
            rule_id = tech.associated_rule_id
            scenario_id = tech.associated_scenario_id
            sources = tech.data_sources

            # Base state
            if not rule_id:
                state = CoverageState.NOT_IMPLEMENTED
                summary = "No detection rule implemented."
            else:
                implemented_count += 1
                state = CoverageState.IMPLEMENTED
                summary = f"Rule {rule_id} implemented."

            # Check Purple Validation
            purple_res = results_map.get(tech_id)
            if purple_res:
                tested_count += 1
                if getattr(purple_res, "result", "") == "PASS":
                    validated_count += 1
                    state = CoverageState.VALIDATED
                    summary = f"Validated via scenario {scenario_id or purple_res.scenario_id}: PASS"
                else:
                    failed_count += 1
                    state = CoverageState.FAILED
                    summary = f"Tested via scenario {scenario_id or purple_res.scenario_id}: FAILED"

            rec = TechniqueCoverageRecord(
                technique_id=tech_id,
                technique_name=tech.name,
                tactic=tech.tactic,
                rule_id=rule_id,
                rule_name=tech.associated_rule_name,
                telemetry_sources=sources,
                purple_scenario_id=scenario_id,
                validation_status=state.value,
                last_validated=getattr(purple_res, "timestamp", None),
                evidence_summary=summary,
            )
            records.append(rec)

        total = len(cls.TECHNIQUES)
        return {
            "total_mapped_techniques": total,
            "implemented_count": implemented_count,
            "tested_count": tested_count,
            "validated_count": validated_count,
            "failed_count": failed_count,
            "implemented_coverage_pct": round((implemented_count / total) * 100, 1) if total > 0 else 0.0,
            "tested_coverage_pct": round((tested_count / total) * 100, 1) if total > 0 else 0.0,
            "validated_coverage_pct": round((validated_count / total) * 100, 1) if total > 0 else 0.0,
            "matrix": [r.to_dict() for r in records],
        }
