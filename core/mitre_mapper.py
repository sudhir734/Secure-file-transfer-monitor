"""
MITRE ATT&CK Mapping and Coverage Evaluation Engine for SFTM.
Provides structured mappings for tactics, techniques, data sources, and coverage analytics.
"""

from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional


@dataclass
class MitreTechnique:
    """Represents a standardized MITRE ATT&CK technique or sub-technique."""
    technique_id: str
    name: str
    tactic: str
    description: str
    data_sources: List[str] = field(default_factory=list)
    detection_guidance: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "description": self.description,
            "data_sources": list(self.data_sources),
            "detection_guidance": self.detection_guidance,
        }


class MitreMatrix:
    """MITRE ATT&CK Matrix repository and coverage evaluator for file transfer and system monitoring."""

    TACTICS = [
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Exfiltration",
        "Impact",
    ]

    TECHNIQUES: Dict[str, MitreTechnique] = {
        # Discovery
        "T1083": MitreTechnique(
            technique_id="T1083",
            name="File and Directory Discovery",
            tactic="Discovery",
            description="Adversaries may enumerate files and directories or search in specific locations of host or in network shares for certain information within a file system.",
            data_sources=["File: File Access", "Command: Command Execution"],
            detection_guidance="Monitor access patterns to sensitive configuration, credential files (.env, /etc/shadow, system32/config), or rapid broad directory enumeration.",
        ),
        # Credential Access
        "T1110.001": MitreTechnique(
            technique_id="T1110.001",
            name="Brute Force: Password Guessing",
            tactic="Credential Access",
            description="Adversaries may systematically guess passwords to authenticate to accounts and services.",
            data_sources=["User Account: User Account Authentication", "Logon Session: Logon Session Creation"],
            detection_guidance="Track repeated authentication failures within short sliding time windows from a single IP or user account.",
        ),
        "T1040": MitreTechnique(
            technique_id="T1040",
            name="Network Sniffing / Cleartext Transport",
            tactic="Credential Access",
            description="Adversaries may capture network traffic to sniff cleartext authentication credentials or sensitive file payloads.",
            data_sources=["Network Traffic: Network Traffic Content"],
            detection_guidance="Enforce strong TLS cipher suites and alert on unencrypted transport protocols or expired certificates.",
        ),
        # Execution
        "T1059": MitreTechnique(
            technique_id="T1059",
            name="Command and Scripting Interpreter",
            tactic="Execution",
            description="Adversaries may abuse command and script interpreters (PowerShell, bash, cmd) to execute commands, scripts, or binaries.",
            data_sources=["Process: Process Creation", "Command: Command Execution"],
            detection_guidance="Correlate file transfers with spawning of LOLBINs or known attacker binaries (e.g. mimikatz, nc, psexec).",
        ),
        # Defense Evasion
        "T1078": MitreTechnique(
            technique_id="T1078",
            name="Valid Accounts / Anomalous Timing",
            tactic="Defense Evasion",
            description="Adversaries may obtain and abuse credentials of existing accounts, often during off-hours to avoid detection.",
            data_sources=["Logon Session: Logon Session Creation", "File: File Modification"],
            detection_guidance="Identify file transfers or sensitive reads occurring outside expected operating hours (e.g. 02:00-05:00 UTC).",
        ),
        # Collection
        "T1560.001": MitreTechnique(
            technique_id="T1560.001",
            name="Archive Collected Data: Archive via Utility",
            tactic="Collection",
            description="Adversaries may compress or encrypt data using utility programs (zip, tar, 7z) prior to exfiltration.",
            data_sources=["File: File Creation", "Process: Process Creation"],
            detection_guidance="Detect creation of archive files in temporary or user directories following high file read volumes.",
        ),
        # Exfiltration
        "T1048.003": MitreTechnique(
            technique_id="T1048.003",
            name="Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted/Non-C2 Protocol",
            tactic="Exfiltration",
            description="Adversaries may steal data by transferring it over alternative protocols like SFTP, FTP, or HTTPS.",
            data_sources=["Network Traffic: Network Traffic Flow", "File: File Access"],
            detection_guidance="Alert on abnormal cumulative data volumes or high transfer burst rates to external endpoints.",
        ),
        "T1041": MitreTechnique(
            technique_id="T1041",
            name="Exfiltration Over C2 Channel",
            tactic="Exfiltration",
            description="Adversaries may steal data by transferring it over existing command and control channels.",
            data_sources=["Network Traffic: Network Traffic Flow"],
            detection_guidance="Identify outbound traffic streams matching known C2 beaconing or tunneling patterns.",
        ),
        # Impact
        "T1565.001": MitreTechnique(
            technique_id="T1565.001",
            name="Data Manipulation: Stored Data Manipulation",
            tactic="Impact",
            description="Adversaries may insert, delete, or manipulate data at rest to influence external outcomes or cover tracks.",
            data_sources=["File: File Modification"],
            detection_guidance="Verify cryptographic SHA-256 hashes against trusted baselines and flag any unauthorized checksum mutations.",
        ),
    }

    @classmethod
    def get_technique(cls, technique_id: str) -> Optional[MitreTechnique]:
        """Retrieve details for a specific MITRE ATT&CK technique."""
        return cls.TECHNIQUES.get(technique_id)

    @classmethod
    def get_techniques_for_tactic(cls, tactic: str) -> List[MitreTechnique]:
        """Retrieve all techniques mapped under a specific tactic."""
        return [t for t in cls.TECHNIQUES.values() if t.tactic.lower() == tactic.lower()]

    @classmethod
    def get_all_tactics(cls) -> List[str]:
        """Get all standard tactics."""
        return list(cls.TACTICS)

    @classmethod
    def get_all_techniques(cls) -> List[MitreTechnique]:
        """Get all defined techniques."""
        return list(cls.TECHNIQUES.values())

    @classmethod
    def evaluate_coverage(
        cls,
        monitored_techniques: List[str],
        observed_detections_by_technique: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate defensive coverage and gaps across the MITRE ATT&CK matrix.
        
        Args:
            monitored_techniques: List of technique IDs with active detection rules.
            observed_detections_by_technique: Optional mapping of technique IDs to observed detection counts.
        """
        total_matrix_techniques = len(cls.TECHNIQUES)
        unique_monitored = list(set(t for t in monitored_techniques if t in cls.TECHNIQUES))
        
        monitored_count = len(unique_monitored)
        coverage_pct = round((monitored_count / total_matrix_techniques) * 100, 1) if total_matrix_techniques > 0 else 0.0

        tactics_coverage: Dict[str, Dict[str, Any]] = {}
        for tactic in cls.TACTICS:
            tactic_techs = cls.get_techniques_for_tactic(tactic)
            if not tactic_techs:
                continue
            tech_ids = [t.technique_id for t in tactic_techs]
            covered_in_tactic = [t for t in tech_ids if t in unique_monitored]
            tactics_coverage[tactic] = {
                "total_techniques": len(tech_ids),
                "covered_techniques": len(covered_in_tactic),
                "techniques": [
                    {
                        "technique_id": t.technique_id,
                        "name": t.name,
                        "is_monitored": t.technique_id in unique_monitored,
                        "observed_detections": (observed_detections_by_technique or {}).get(t.technique_id, 0),
                    }
                    for t in tactic_techs
                ],
            }

        gaps = [
            t.to_dict()
            for t in cls.TECHNIQUES.values()
            if t.technique_id not in unique_monitored
        ]

        return {
            "total_techniques": total_matrix_techniques,
            "monitored_techniques_count": monitored_count,
            "coverage_percentage": coverage_pct,
            "monitored_technique_ids": unique_monitored,
            "tactics_breakdown": tactics_coverage,
            "gaps": gaps,
        }
