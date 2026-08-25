"""
Purple Team Scenario: Sensitive File & Credential Discovery (T1083).
"""

import os
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class SensitiveFileAccessScenario(PurpleScenario):
    """Simulates unauthorized discovery and access to sensitive credential / config files."""

    scenario_id = "PURPLE-001"
    name = "Sensitive File & Credential Discovery"
    description = "Emulates adversary discovering and accessing restricted credentials (.env / /etc/shadow)."
    mitre_tactic = "Discovery"
    mitre_technique = "T1083"
    expected_rule_id = "SFTM-PATH-001"
    expected_severity = "critical"

    def setup(self, lab_dir: str) -> None:
        # Create dummy restricted file inside lab sandbox
        self.target_file = os.path.join(lab_dir, ".env")
        with open(self.target_file, "w") as f:
            f.write("DB_PASSWORD=SuperSecretPass123!\n")

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        # Produce realistic SecurityEvent for the accessed sensitive path
        event = SecurityEvent(
            event_type="file_accessed",
            source="filesystem",
            action="read",
            username="attacker_recon",
            filename=".env",
            filepath=self.target_file,
            file_size=len("DB_PASSWORD=SuperSecretPass123!\n"),
            process_name="cmd.exe",
            process_pid=4412,
        )
        event_bus.publish(event)
