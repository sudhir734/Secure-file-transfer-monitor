"""
Phase 29 Test Suite: End-to-End Security Certification (CERT-001).
Validates:
- Complete clean-environment CERT-001 scenario execution.
- Telemetry -> Normalization -> Detection -> Incident -> Hunting -> Forensics.
- Verification of docs/CERTIFICATION_REPORT.md output.
"""

import os
import tempfile
import unittest

from config import Config
from core.certification_runner import CertificationRunner, CertificationResult
from database import Database


class TestPhase29SecurityCertification(unittest.TestCase):
    """Test suite for Phase 29 CERT-001 End-to-End Security Certification."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase29_")
        self.db_path = os.path.join(self.temp_dir.name, "cert.db")
        self.report_path = os.path.join(self.temp_dir.name, "CERTIFICATION_REPORT.md")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()
        self.db = Database(self.db_path)
        self.runner = CertificationRunner(config=self.config, db=self.db)

    def tearDown(self):
        if hasattr(self.runner, "logger") and hasattr(self.runner.logger, "logger"):
            for h in list(self.runner.logger.logger.handlers):
                try:
                    h.close()
                    self.runner.logger.logger.removeHandler(h)
                except Exception:
                    pass
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_cert_001_end_to_end_pass(self):
        """Test CERT-001 scenario executes cleanly and passes with 100% across all 10 stages."""
        result = self.runner.run_certification(report_path=self.report_path, verbose=False)

        self.assertIsInstance(result, CertificationResult)
        self.assertEqual(result.status, "PASS")
        self.assertEqual(result.forensic_chain_status, "VERIFIED")
        self.assertEqual(result.detection_coverage_pct, 100.0)
        self.assertGreater(result.events_collected, 0)
        self.assertGreater(result.detections_triggered, 0)
        self.assertGreater(result.incidents_correlated, 0)

        # Verify markdown report generation
        self.assertTrue(os.path.exists(self.report_path))
        with open(self.report_path, "r", encoding="utf-8") as f:
            content = f.read()
            self.assertIn("CERT-001", content)
            self.assertIn("PASS", content)


if __name__ == "__main__":
    unittest.main()
