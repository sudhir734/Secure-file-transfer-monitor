"""
Purple Team Scenario: After-Hours Data Movement Anomaly (T1078).
"""

from datetime import datetime, timezone
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class AfterHoursTransferScenario(PurpleScenario):
    """Simulates sensitive file access occurring during abnormal after-hours window (03:30 UTC)."""

    scenario_id = "PURPLE-006"
    name = "After-Hours Data Movement Anomaly"
    description = "Emulates adversary utilizing valid credentials to transfer confidential files at 03:30 UTC."
    mitre_tactic = "Defense Evasion"
    mitre_technique = "T1078"
    expected_rule_id = "SFTM-TIME-001"
    expected_severity = "medium"

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        # Fixed after-hours UTC timestamp (03:30:00 UTC)
        after_hours_iso = "2026-08-25T03:30:00+00:00"

        event = SecurityEvent(
            timestamp=after_hours_iso,
            event_type="file_transfer",
            source="filesystem",
            action="upload",
            username="night_operator",
            filename="quarterly_financials.xlsx",
            filepath="/data/finance/quarterly_financials.xlsx",
            file_size=5 * 1024 * 1024,
            protocol="SFTP",
            destination_ip="198.51.100.99",
        )
        event_bus.publish(event)
