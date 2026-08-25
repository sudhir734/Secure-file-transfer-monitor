"""
Purple Team Scenario: High-Volume Data Exfiltration (T1048.003).
"""

import os
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class MassFileActivityScenario(PurpleScenario):
    """Simulates high-volume file transfer exceeding threshold limits."""

    scenario_id = "PURPLE-003"
    name = "High-Volume Data Exfiltration"
    description = "Emulates adversary staging and exfiltrating large volumes of confidential files."
    mitre_tactic = "Exfiltration"
    mitre_technique = "T1048.003"
    expected_rule_id = "SFTM-EXFIL-001"
    expected_severity = "high"

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        user = "compromised_user"
        dst_ip = "203.0.113.88"

        # Emit 6 file transfer events totalling > 60MB
        for i in range(6):
            event = SecurityEvent(
                event_type="file_transfer",
                source="filesystem",
                action="upload",
                username=user,
                source_ip="10.0.1.50",
                destination_ip=dst_ip,
                protocol="HTTPS",
                filename=f"customer_records_part{i+1}.tar.gz",
                filepath=os.path.join(lab_dir, f"customer_records_part{i+1}.tar.gz"),
                file_size=12 * 1024 * 1024,  # 12MB each
                status="completed",
                result="success",
            )
            event_bus.publish(event)
