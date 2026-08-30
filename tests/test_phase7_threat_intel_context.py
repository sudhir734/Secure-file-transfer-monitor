"""
Phase 7 Test Suite: Threat Intelligence and Context Engine.
Validates:
- PT-TI-001: Controlled threat IP match elevates detection context and confidence
- PT-TI-002: Expired IOCs are safely ignored (Zero Stale-Intelligence False Alarms)
- PT-TI-003: Administrative dual-use tools in isolation (e.g. powershell.exe) do NOT trigger false positives
- PT-TI-004: Dual-use tools combined with sensitive access trigger verified high-confidence alerts
"""

import unittest
from datetime import datetime, timezone
from models.indicator import ThreatIndicator, IndicatorType, ConfidenceLevel, IndicatorStatus
from models.security_event import SecurityEvent
from core.threat_intel_engine import ThreatIntelEngine


class TestPhase7ThreatIntelContext(unittest.TestCase):
    """Test suite for Phase 7 Threat Intelligence Context Engine."""

    def setUp(self):
        self.ti_engine = ThreatIntelEngine()

    def test_pt_ti_001_controlled_threat_ip_match(self):
        """PT-TI-001: Active high-confidence threat IP match triggers context detection."""
        ioc = ThreatIndicator(
            indicator_type=IndicatorType.IP.value,
            value="198.51.100.99",
            source="C2_Blocklist",
            confidence=ConfidenceLevel.HIGH.value,
            description="Known Cobalt Strike C2 server",
        )
        self.ti_engine.add_indicator(ioc)

        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username="compromised_user",
            destination_ip="198.51.100.99",
            filename="data.zip",
        )

        det = self.ti_engine.evaluate_threat_context(event)
        self.assertIsNotNone(det)
        self.assertEqual(det.rule_id, "SFTM-INTEL-002")
        self.assertEqual(det.severity, "critical")
        self.assertEqual(det.risk_score, 90)

    def test_pt_ti_002_expired_indicator_ignored(self):
        """PT-TI-002: Stale expired indicator is ignored, preventing false positive."""
        expired_ioc = ThreatIndicator(
            indicator_type=IndicatorType.IP.value,
            value="203.0.113.5",
            source="Old_Feed",
            confidence=ConfidenceLevel.HIGH.value,
            expiry="2020-01-01T00:00:00+00:00",  # Expired in past
            description="Historic scanner IP",
        )
        self.ti_engine.add_indicator(expired_ioc)

        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            source_ip="203.0.113.5",
            filename="normal.pdf",
        )

        det = self.ti_engine.evaluate_threat_context(event)
        self.assertIsNone(det)  # Correctly ignored!

    def test_pt_ti_003_administrative_process_in_isolation_no_false_positive(self):
        """PT-TI-003: Administrative tool (powershell.exe) in isolation does NOT trigger critical alarm."""
        ps_ioc = ThreatIndicator(
            indicator_type=IndicatorType.PROCESS.value,
            value="powershell.exe",
            source="DualUse_Catalog",
            confidence=ConfidenceLevel.LOW.value,
            description="PowerShell script execution",
        )
        self.ti_engine.add_indicator(ps_ioc)

        # Normal routine maintenance file operation using powershell
        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_created",
            action="create",
            username="sysadmin",
            process_name="powershell.exe",
            filepath="C:/ProgramData/logs/backup.log",
        )

        det = self.ti_engine.evaluate_threat_context(event)
        self.assertIsNone(det)  # Suppressed false positive!

    def test_pt_ti_004_administrative_process_with_sensitive_access_triggers_alert(self):
        """PT-TI-004: powershell.exe accessing sensitive secret path triggers validated alert."""
        ps_ioc = ThreatIndicator(
            indicator_type=IndicatorType.PROCESS.value,
            value="powershell.exe",
            source="DualUse_Catalog",
            confidence=ConfidenceLevel.LOW.value,
            description="PowerShell script execution",
        )
        self.ti_engine.add_indicator(ps_ioc)

        # Suspicious activity: powershell accessing .env secret credentials
        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="file_transfer",
            action="upload",
            username="attacker",
            process_name="powershell.exe",
            filepath="/var/app/sensitive/.env",
        )

        det = self.ti_engine.evaluate_threat_context(event)
        self.assertIsNotNone(det)
        self.assertEqual(det.rule_id, "SFTM-INTEL-002")


if __name__ == "__main__":
    unittest.main()
