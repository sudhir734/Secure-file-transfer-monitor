"""
Purple Team Scenario: Insecure Protocol & Cipher Violation (T1040).
"""

from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class InsecureEncryptionScenario(PurpleScenario):
    """Simulates transmission over unencrypted/weak cipher or expired TLS certificate."""

    scenario_id = "PURPLE-007"
    name = "Insecure Protocol & Cipher Violation"
    description = "Emulates unencrypted cleartext data movement or deprecated cipher negotiation (T1040)."
    mitre_tactic = "Credential Access"
    mitre_technique = "T1040"
    expected_rule_id = "SFTM-ENC-001"
    expected_severity = "high"

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        event = SecurityEvent(
            event_type="encryption_audit",
            source="encryption_auditor",
            action="audit",
            source_ip="192.168.1.200",
            protocol="FTP",
            result="failure",
            status="invalid",
            severity="high",
            metadata={
                "cipher_suite": "TLS_NULL_WITH_NULL_NULL",
                "validation_error": "Cleartext transport protocol in use without SSL/TLS wrapper",
                "is_valid": False,
            },
        )
        event_bus.publish(event)
