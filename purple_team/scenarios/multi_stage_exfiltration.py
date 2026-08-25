"""
Purple Team Scenario: Multi-Stage Attack Lifecycle & Exfiltration Kill Chain.
Emulates complete kill chain: Login -> Sensitive Directory Access -> Batch Read -> Archive Staging -> Exfiltration.
"""

from datetime import datetime, timezone
import os
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from purple_team.scenario_base import PurpleScenario


class MultiStageExfiltrationScenario(PurpleScenario):
    """
    Emulates a full multi-stage adversary campaign:
    Authentication -> Discovery -> Collection -> Staging -> Exfiltration.
    """

    scenario_id = "PURPLE-008"
    name = "Multi-Stage Attack Lifecycle: Recon to Exfiltration"
    description = "Emulates complete sequential kill chain from initial access to sensitive staging and external data exfiltration."
    mitre_tactic = "Exfiltration"
    mitre_technique = "T1048.003"
    expected_rule_id = "SFTM-EXFIL-001"
    expected_severity = "high"

    def setup(self, lab_dir: str) -> None:
        self.sensitive_file = os.path.join(lab_dir, ".env")
        with open(self.sensitive_file, "w") as f:
            f.write("API_KEY=LiveProductionApiKeySecret999\n")

        self.archive_file = os.path.join(lab_dir, "staged_exfil.zip")
        with open(self.archive_file, "wb") as f:
            f.write(b"PK_MOCK_ARCHIVE_DATA_PAYLOAD" * 1000)

    def execute(
        self,
        lab_dir: str,
        event_bus: EventBus,
        detection_engine: DetectionEngine,
    ) -> None:
        user = "apt_operator"
        src_ip = "198.51.100.77"
        dst_ip = "203.0.113.200"

        # Step 1: 01:58 - Login
        event_bus.publish(SecurityEvent(
            timestamp="2026-08-25T01:58:00+00:00",
            event_type="access_login",
            source="access_logger",
            action="login",
            username=user,
            source_ip=src_ip,
            status="authenticated",
            result="success",
            protocol="SFTP",
        ))

        # Step 2: 02:01 - Sensitive Directory & File Access
        event_bus.publish(SecurityEvent(
            timestamp="2026-08-25T02:01:00+00:00",
            event_type="file_accessed",
            source="filesystem",
            action="read",
            username=user,
            source_ip=src_ip,
            filename=".env",
            filepath=self.sensitive_file,
            protocol="LOCAL_FS",
        ))

        # Step 3: 02:03 - Multi-file Collection Read
        for i in range(1, 5):
            event_bus.publish(SecurityEvent(
                timestamp=f"2026-08-25T02:03:{i:02d}+00:00",
                event_type="file_accessed",
                source="filesystem",
                action="read",
                username=user,
                source_ip=src_ip,
                filename=f"confidential_doc_{i}.pdf",
                filepath=os.path.join(lab_dir, f"confidential_doc_{i}.pdf"),
                file_size=500000,
            ))

        # Step 4: 02:05 - Archive Created
        event_bus.publish(SecurityEvent(
            timestamp="2026-08-25T02:05:00+00:00",
            event_type="file_created",
            source="filesystem",
            action="create",
            username=user,
            source_ip=src_ip,
            filename="staged_exfil.zip",
            filepath=self.archive_file,
            file_size=60 * 1024 * 1024,
            process_name="7z.exe",
        ))

        # Step 5: 02:07 - Transfer Initiated
        # Step 6: 02:08 - External Destination Exfiltration Upload
        event_bus.publish(SecurityEvent(
            timestamp="2026-08-25T02:08:00+00:00",
            event_type="file_transfer",
            source="filesystem",
            action="upload",
            username=user,
            source_ip=src_ip,
            destination_ip=dst_ip,
            filename="staged_exfil.zip",
            filepath=self.archive_file,
            file_size=60 * 1024 * 1024,
            protocol="HTTPS",
            status="completed",
            result="success",
        ))
