"""
Purple Team Scenario: Threat Intel Tool Execution (T1059).
"""

import os
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class ThreatIntelToolScenario(PurpleScenario):
    """Simulates staging or execution of known hacking utility / LOLBIN."""

    scenario_id = "PURPLE-005"
    name = "Threat Intel Tool Execution (Mimikatz)"
    description = "Emulates adversary staging and running known credential harvesting tool (mimikatz.exe)."
    mitre_tactic = "Execution"
    mitre_technique = "T1059"
    expected_rule_id = "SFTM-INTEL-001"
    expected_severity = "high"

    def setup(self, lab_dir: str) -> None:
        self.tool_path = os.path.join(lab_dir, "mimikatz.exe")
        with open(self.tool_path, "w") as f:
            f.write("MZ_MOCK_TEST_BINARY_HEADER")

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        event = SecurityEvent(
            event_type="file_created",
            source="filesystem",
            action="create",
            username="lateral_mover",
            filename="mimikatz.exe",
            filepath=self.tool_path,
            process_name="powershell.exe",
            process_pid=5912,
            protocol="LOCAL_FS",
        )
        event_bus.publish(event)
