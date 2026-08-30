"""
Phase 22: Adversary Emulation Lab & Detection Regression Engine for SFTM.
Executes controlled adversarial behavior scenarios against the SFTM telemetry and detection pipeline:
- SCN-001: Bulk File Collection (SFTM-EXFIL-001 / T1048.003)
- SCN-002: Sensitive File Access (SFTM-PATH-001 / T1083)
- SCN-003: File Integrity Change (SFTM-INTEG-001 / T1565.001)
- SCN-004: Unusual Transfer Volume (SFTM-EXFIL-001 / T1048.003)
- SCN-005: Repeated Authentication Failure (SFTM-AUTH-001 / T1110.001)
- SCN-006: Suspicious Archive Creation (SFTM-ARCH-001 / T1560.001)
- SCN-007: Off-Hours Data Movement (SFTM-TIME-001 / T1078)
- SCN-008: Insecure TLS Protocol Connection (SFTM-TLS-001 / T1573)

Generates empirical coverage matrices and regression test reports with zero mock data.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
import time
from typing import Dict, Any, List, Optional, Callable

from config import Config
from database import Database
from logger import StructuredLogger, get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from core.incident_correlator import IncidentCorrelator
from models.security_event import SecurityEvent
from models.detection_rule import Detection


@dataclass
class EmulationScenario:
    """Definition of a safe, controlled adversarial behavior scenario."""
    scenario_id: str
    name: str
    category: str
    description: str
    objective: str
    mitre_technique: str
    expected_rule_id: str
    expected_severity: str
    expect_incident: bool
    event_generator: Callable[[], List[SecurityEvent]]


@dataclass
class ScenarioResult:
    """Empirical outcome of an executed emulation scenario."""
    scenario_id: str
    name: str
    mitre_technique: str
    expected_rule_id: str
    events_generated: int
    detections_fired: int
    matched_rules: List[str]
    incident_created: bool
    expected_rule_triggered: bool
    status: str  # PASS / FAIL
    failure_reason: Optional[str] = None
    execution_time_ms: float = 0.0

    @property
    def passed(self) -> bool:
        return self.status == "PASS"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "mitre_technique": self.mitre_technique,
            "expected_rule_id": self.expected_rule_id,
            "events_generated": self.events_generated,
            "detections_fired": self.detections_fired,
            "matched_rules": self.matched_rules,
            "incident_created": self.incident_created,
            "expected_rule_triggered": self.expected_rule_triggered,
            "status": self.status,
            "failure_reason": self.failure_reason,
            "execution_time_ms": round(self.execution_time_ms, 2),
        }


class AdversaryEmulationLab:
    """
    Adversary Emulation Lab and Regression Validation Harness.
    Executes controlled telemetry sequences against the active DetectionEngine and Correlator.
    """

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
        logger: Optional[StructuredLogger] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = logger or get_logger(self.config.log)
        self.scenarios: Dict[str, EmulationScenario] = {}
        self._register_default_scenarios()

    def _register_default_scenarios(self) -> None:
        """Register the 8 realistic file-security behavior scenarios."""
        
        # SCN-001: Bulk File Collection
        def gen_scn_001() -> List[SecurityEvent]:
            events = []
            now = datetime.now(timezone.utc).isoformat()
            for i in range(6):
                events.append(SecurityEvent(
                    timestamp=now,
                    event_type="file_access",
                    source="filesystem",
                    action="read",
                    username="emulation_user_001",
                    source_ip="192.168.10.101",
                    filename=f"customer_record_{i}.csv",
                    filepath=f"/data/exports/customer_record_{i}.csv",
                    file_size=1024 * 1024 * 10,  # 10MB each (60MB total)
                ))
            return events

        self.scenarios["SCN-001"] = EmulationScenario(
            scenario_id="SCN-001",
            name="Bulk File Collection",
            category="Collection",
            description="Simulate rapid multi-file reading exceeding 5 files and 50MB.",
            objective="Validate bulk file access threshold detection across sliding window.",
            mitre_technique="T1048.003",
            expected_rule_id="SFTM-EXFIL-001",
            expected_severity="high",
            expect_incident=True,
            event_generator=gen_scn_001,
        )

        # SCN-002: Sensitive File Access
        def gen_scn_002() -> List[SecurityEvent]:
            return [SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_access",
                source="filesystem",
                action="read",
                username="intruder_002",
                source_ip="192.168.10.102",
                filename=".env",
                filepath="/var/app/backend/.env",
            )]

        self.scenarios["SCN-002"] = EmulationScenario(
            scenario_id="SCN-002",
            name="Sensitive File Access",
            category="Credential Access",
            description="Simulate unauthorized discovery and reading of restricted environment credentials.",
            objective="Validate immediate critical detection on restricted file paths.",
            mitre_technique="T1083",
            expected_rule_id="SFTM-PATH-001",
            expected_severity="critical",
            expect_incident=True,
            event_generator=gen_scn_002,
        )

        # SCN-003: File Integrity Tampering
        def gen_scn_003() -> List[SecurityEvent]:
            return [SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_tampered",
                source="integrity_monitor",
                action="modify",
                username="tamper_actor",
                source_ip="192.168.10.103",
                filename="core_config.json",
                filepath="/etc/sftm/core_config.json",
                hash_before="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                hash_after="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )]

        self.scenarios["SCN-003"] = EmulationScenario(
            scenario_id="SCN-003",
            name="File Integrity Change",
            category="Tampering",
            description="Simulate unauthorized post-transfer file modification with SHA-256 hash mismatch.",
            objective="Validate detection of cryptographic checksum drift.",
            mitre_technique="T1565.001",
            expected_rule_id="SFTM-INTEG-001",
            expected_severity="high",
            expect_incident=True,
            event_generator=gen_scn_003,
        )

        # SCN-004: Unusual Transfer Volume
        def gen_scn_004() -> List[SecurityEvent]:
            return [SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="volume_actor",
                source_ip="198.51.100.77",
                filename="database_dump.tar.gz",
                file_size=150 * 1024 * 1024,  # 150 MB
                protocol="SFTP",
            )]

        self.scenarios["SCN-004"] = EmulationScenario(
            scenario_id="SCN-004",
            name="Unusual Transfer Volume",
            category="Exfiltration",
            description="Simulate single massive upload payload crossing 50MB exfiltration threshold.",
            objective="Validate volume-based detection on individual high-bandwidth transfers.",
            mitre_technique="T1048.003",
            expected_rule_id="SFTM-EXFIL-001",
            expected_severity="high",
            expect_incident=True,
            event_generator=gen_scn_004,
        )

        # SCN-005: Repeated Authentication Failure
        def gen_scn_005() -> List[SecurityEvent]:
            now = datetime.now(timezone.utc).isoformat()
            return [
                SecurityEvent(
                    timestamp=now,
                    event_type="sftp.authentication.failure",
                    source="sftp_sensor",
                    action="login_failed",
                    username="brute_actor",
                    source_ip="203.0.113.99",
                    protocol="SFTP",
                    status="auth_failed",
                ) for _ in range(5)
            ]

        self.scenarios["SCN-005"] = EmulationScenario(
            scenario_id="SCN-005",
            name="Repeated Authentication Failure",
            category="Credential Access",
            description="Simulate rapid 5x failed SSH/SFTP login attempts from single source IP.",
            objective="Validate brute-force threshold detection over sliding window.",
            mitre_technique="T1110.001",
            expected_rule_id="SFTM-AUTH-001",
            expected_severity="high",
            expect_incident=True,
            event_generator=gen_scn_005,
        )

        # SCN-006: Suspicious Archive Creation
        def gen_scn_006() -> List[SecurityEvent]:
            return [SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="file_created",
                source="filesystem",
                action="create",
                username="archive_actor",
                source_ip="192.168.10.106",
                filename="exfil_payload.zip",
                filepath="/tmp/exfil_payload.zip",
                file_size=20 * 1024 * 1024,
            )]

        self.scenarios["SCN-006"] = EmulationScenario(
            scenario_id="SCN-006",
            name="Suspicious Archive Creation",
            category="Collection",
            description="Simulate staging compressed archive (.zip) prior to data transfer.",
            objective="Validate staging artifact detection on filesystem.",
            mitre_technique="T1560.001",
            expected_rule_id="SFTM-ARCH-001",
            expected_severity="medium",
            expect_incident=False,
            event_generator=gen_scn_006,
        )

        # SCN-007: Off-Hours Data Movement
        def gen_scn_007() -> List[SecurityEvent]:
            # Construct UTC timestamp at 03:30 AM
            now_dt = datetime.now(timezone.utc).replace(hour=3, minute=30, second=0)
            return [SecurityEvent(
                timestamp=now_dt.isoformat(),
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="night_actor",
                source_ip="198.51.100.88",
                filename="ledger.xlsx",
                file_size=5 * 1024 * 1024,
                protocol="SFTP",
            )]

        self.scenarios["SCN-007"] = EmulationScenario(
            scenario_id="SCN-007",
            name="Off-Hours Data Movement",
            category="Defense Evasion",
            description="Simulate file transfer activity occurring between 02:00 and 05:00 UTC.",
            objective="Validate temporal anomaly detection during quiet hours.",
            mitre_technique="T1078",
            expected_rule_id="SFTM-TIME-001",
            expected_severity="medium",
            expect_incident=False,
            event_generator=gen_scn_007,
        )

        # SCN-008: Insecure TLS Protocol Connection
        def gen_scn_008() -> List[SecurityEvent]:
            return [SecurityEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type="https.tls.validation.failure",
                source="https_sensor",
                action="connect",
                username="legacy_client",
                source_ip="198.51.100.99",
                protocol="HTTPS",
                status="insecure_tls",
                metadata={"tls_version": "TLSv1.0", "cipher": "RC4-MD5"},
            )]

        self.scenarios["SCN-008"] = EmulationScenario(
            scenario_id="SCN-008",
            name="Insecure TLS Protocol Connection",
            category="Insecure Protocol",
            description="Simulate HTTPS connection using deprecated TLS 1.0 protocol version.",
            objective="Validate detection of outdated cryptographic handshakes.",
            mitre_technique="T1573",
            expected_rule_id="SFTM-TLS-001",
            expected_severity="high",
            expect_incident=False,
            event_generator=gen_scn_008,
        )

    def run_scenario(self, scenario_id: str) -> ScenarioResult:
        """Execute a single scenario through an isolated detection and correlator pipeline."""
        scenario = self.scenarios.get(scenario_id)
        if not scenario:
            return ScenarioResult(
                scenario_id=scenario_id,
                name="Unknown Scenario",
                mitre_technique="N/A",
                expected_rule_id="N/A",
                events_generated=0,
                detections_fired=0,
                matched_rules=[],
                incident_created=False,
                expected_rule_triggered=False,
                status="FAIL",
                failure_reason=f"Scenario {scenario_id} is not registered in emulation library.",
            )

        start_time = time.perf_counter()
        
        # Build fresh pipeline components
        bus = EventBus(self.logger)
        detection_engine = DetectionEngine(self.config, self.db, self.logger)
        incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)

        captured_detections: List[Detection] = []
        captured_incidents = []

        bus.subscribe(detection_engine.evaluate)
        bus.subscribe(incident_correlator.process_event)
        detection_engine.register_callback(lambda d: captured_detections.append(d))
        detection_engine.register_callback(incident_correlator.process_detection)
        incident_correlator.register_callback(lambda inc: captured_incidents.append(inc))

        # Generate controlled telemetry events
        events = scenario.event_generator()
        for e in events:
            bus.publish(e)

        time.sleep(0.05)
        duration_ms = (time.perf_counter() - start_time) * 1000.0

        matched_rules = [d.rule_id for d in captured_detections]
        rule_triggered = scenario.expected_rule_id in matched_rules

        status = "PASS"
        failure_reason = None
        if not rule_triggered:
            status = "FAIL"
            failure_reason = f"Expected rule {scenario.expected_rule_id} did not fire (Triggered: {matched_rules})"
        elif scenario.expect_incident and len(captured_incidents) == 0:
            status = "FAIL"
            failure_reason = "Expected Incident creation, but zero incidents correlated."

        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            name=scenario.name,
            mitre_technique=scenario.mitre_technique,
            expected_rule_id=scenario.expected_rule_id,
            events_generated=len(events),
            detections_fired=len(captured_detections),
            matched_rules=matched_rules,
            incident_created=len(captured_incidents) > 0,
            expected_rule_triggered=rule_triggered,
            status=status,
            failure_reason=failure_reason,
            execution_time_ms=duration_ms,
        )

    def run_all_scenarios(self) -> List[ScenarioResult]:
        """Execute all registered adversary emulation scenarios."""
        return [self.run_scenario(sid) for sid in sorted(self.scenarios.keys())]

    def generate_coverage_matrix_markdown(self, results: Optional[List[ScenarioResult]] = None) -> str:
        """Generate an empirical Markdown coverage matrix table from live validation results."""
        if results is None:
            results = self.run_all_scenarios()

        passed = sum(1 for r in results if r.status == "PASS")
        total = len(results)
        pct = (passed / total * 100.0) if total > 0 else 0.0

        lines = [
            "# SFTM Adversary Emulation & MITRE ATT&CK Coverage Matrix",
            "",
            f"**Validation Timestamp:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            f"**Total Scenarios:** {total} | **Passed:** {passed} | **Failed:** {total - passed} | **Empirical Coverage:** {pct:.1f}%",
            "",
            "| Scenario ID | Scenario Name | MITRE ATT&CK | Expected Rule | Telemetry Events | Detections | Incident? | Result |",
            "|:---|:---|:---|:---|:---:|:---:|:---:|:---:|",
        ]

        for r in results:
            res_icon = "[PASS]" if r.status == "PASS" else "[FAIL]"
            inc_icon = "Yes" if r.incident_created else "No"
            lines.append(
                f"| `{r.scenario_id}` | {r.name} | `{r.mitre_technique}` | `{r.expected_rule_id}` | {r.events_generated} | {r.detections_fired} | {inc_icon} | **{res_icon}** |"
            )

        lines.extend([
            "",
            "## Empirical Validation Rationale",
            "Unlike static spreadsheets or simulated percentages, every row above represents real telemetry execution",
            "dispatched through the active Detection Engine and Incident Correlator during this test session.",
        ])

        return "\n".join(lines)
