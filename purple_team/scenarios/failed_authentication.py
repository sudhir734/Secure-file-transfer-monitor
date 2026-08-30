"""
Purple Team Scenario: Brute Force Authentication Burst (T1110.001).
"""

from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class FailedAuthenticationScenario(PurpleScenario):
    """Simulates rapid authentication failures exceeding brute force threshold."""

    scenario_id = "PURPLE-002"
    name = "Brute Force Authentication Burst"
    description = "Emulates adversary executing rapid credential stuffing/password spraying against file transfer endpoint."
    mitre_tactic = "Credential Access"
    mitre_technique = "T1110.001"
    expected_rule_id = "SFTM-AUTH-001"
    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        source_ip = "198.51.100.45"
        target_user = "sftp_admin"

        # Emit 5 consecutive authentication failure events through normalized telemetry
        for i in range(5):
            event = SecurityEvent(
                event_type="auth_failure",
                source="SFTP_SENSOR",
                action="login",
                source_ip=source_ip,
                username=target_user,
                protocol="SFTP",
                status="auth_failed",
                result="failure",
                severity="high",
                metadata={"attempt_number": i + 1, "failure_reason": "invalid_credentials"},
            )
            event_bus.publish(event)
