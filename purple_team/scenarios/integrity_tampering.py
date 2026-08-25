"""
Purple Team Scenario: Cryptographic File Integrity Violation (T1565.001).
"""

import hashlib
import os
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class IntegrityTamperingScenario(PurpleScenario):
    """Simulates unauthorized modification of a file resulting in checksum verification failure."""

    scenario_id = "PURPLE-004"
    name = "Cryptographic File Tampering / Checksum Mismatch"
    description = "Emulates adversary manipulating critical stored files causing cryptographic hash mismatch."
    mitre_tactic = "Impact"
    mitre_technique = "T1565.001"
    expected_rule_id = "SFTM-INT-001"
    expected_severity = "critical"

    def setup(self, lab_dir: str) -> None:
        self.target_path = os.path.join(lab_dir, "critical_binary.dat")
        with open(self.target_path, "wb") as f:
            f.write(b"ORIGINAL_TRUSTED_FIRMWARE_PAYLOAD_V1")
        self.original_hash = hashlib.sha256(b"ORIGINAL_TRUSTED_FIRMWARE_PAYLOAD_V1").hexdigest()

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        # Tamper with file
        with open(self.target_path, "wb") as f:
            f.write(b"TAMPERED_MALICIOUS_FIRMWARE_PAYLOAD_V2")
        tampered_hash = hashlib.sha256(b"TAMPERED_MALICIOUS_FIRMWARE_PAYLOAD_V2").hexdigest()

        # Produce integrity check failure event
        event = SecurityEvent(
            event_type="integrity_check",
            source="integrity_checker",
            action="verify",
            filename="critical_binary.dat",
            filepath=self.target_path,
            hash_before=self.original_hash,
            hash_after=tampered_hash,
            result="failure",
            status="tampered",
            severity="critical",
            metadata={
                "error": f"Hash mismatch: expected {self.original_hash}, got {tampered_hash}",
                "expected_hash": self.original_hash,
                "calculated_hash": tampered_hash,
            },
        )
        event_bus.publish(event)
