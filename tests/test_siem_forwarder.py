"""
Unit tests for SiemForwarder (CEF & Syslog formatting).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.siem_forwarder import SiemForwarder
from models.security_event import SecurityEvent
from models.detection_rule import Detection
from models.incident import Incident


class TestSiemForwarder(unittest.TestCase):
    """Test suite for SIEM formatting."""

    def test_cef_format_security_event(self):
        """Verify CEF formatting for SecurityEvent."""
        ev = SecurityEvent(
            event_type="file_transfer",
            action="upload",
            username="analyst",
            source_ip="10.0.0.5",
            destination_ip="198.51.100.1",
            filename="data.tar.gz",
            file_size=2000000,
        )
        cef = SiemForwarder.format_cef(ev)
        self.assertTrue(cef.startswith("CEF:0|SFTM|SecureFileTransferMonitor|0.2|file_transfer"))
        self.assertIn("suser=analyst", cef)
        self.assertIn("src=10.0.0.5", cef)

    def test_cef_format_detection(self):
        """Verify CEF formatting for Detection."""
        det = Detection(
            rule_id="SFTM-PATH-001",
            rule_name="Restricted File Access",
            severity="critical",
            mitre_technique="T1083",
            mitre_tactic="Discovery",
            risk_score=85,
            message="Restricted path accessed: .env",
        )
        cef = SiemForwarder.format_cef(det)
        self.assertIn("SFTM-PATH-001", cef)
        self.assertIn("cs1=T1083", cef)
        self.assertIn("cs2=Discovery", cef)

    def test_rfc5424_syslog_format(self):
        """Verify RFC 5424 Syslog wrapping."""
        inc = Incident(incident_id="INC-SIEM01", title="Exfiltration Attack", severity="critical")
        syslog = SiemForwarder.format_rfc5424_syslog(inc)
        self.assertTrue(syslog.startswith("<134>1 "))
        self.assertIn("sftm-node sftm", syslog)
        self.assertIn("CEF:0|SFTM|SecureFileTransferMonitor", syslog)


if __name__ == "__main__":
    unittest.main()
