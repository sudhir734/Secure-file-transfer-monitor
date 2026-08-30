"""
Phase 22 Test Suite: Adversary Emulation Lab & Detection Regression.
Validates:
- Full execution of SCN-001 through SCN-008 controlled attack scenarios.
- Expected rule triggers (SFTM-EXFIL-001, SFTM-PATH-001, SFTM-INTEG-001, SFTM-AUTH-001, SFTM-ARCH-001, SFTM-TIME-001, SFTM-TLS-001).
- Incident correlation expectations on multi-event scenarios.
- Empirical MITRE ATT&CK coverage matrix generation.
- Automated regression validation against detection logic changes.
"""

import os
import tempfile
import unittest

from config import Config
from database import Database
from core.emulation_lab import AdversaryEmulationLab, ScenarioResult


class TestPhase22AdversaryEmulation(unittest.TestCase):
    """Test suite for Phase 22 Adversary Emulation Lab and Regression Testing."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase22_")
        self.db_path = os.path.join(self.temp_dir.name, "emulation.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.lab = AdversaryEmulationLab(config=self.config, db=self.db)

    def tearDown(self):
        if hasattr(self.lab, "logger") and hasattr(self.lab.logger, "logger"):
            for h in list(self.lab.logger.logger.handlers):
                try:
                    h.close()
                    self.lab.logger.logger.removeHandler(h)
                except Exception:
                    pass
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_scn_001_bulk_file_collection(self):
        """SCN-001: Bulk File Collection triggers SFTM-EXFIL-001 and creates incident."""
        res = self.lab.run_scenario("SCN-001")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-EXFIL-001")
        self.assertGreaterEqual(res.events_generated, 5)
        self.assertTrue(res.incident_created)

    def test_scn_002_sensitive_file_access(self):
        """SCN-002: Sensitive File Access (.env) triggers SFTM-PATH-001."""
        res = self.lab.run_scenario("SCN-002")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-PATH-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_003_file_integrity_tampering(self):
        """SCN-003: File Integrity Tampering triggers SFTM-INTEG-001."""
        res = self.lab.run_scenario("SCN-003")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-INTEG-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_004_unusual_transfer_volume(self):
        """SCN-004: 150MB transfer triggers SFTM-EXFIL-001."""
        res = self.lab.run_scenario("SCN-004")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-EXFIL-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_005_repeated_authentication_failure(self):
        """SCN-005: 5x failed auth triggers SFTM-AUTH-001."""
        res = self.lab.run_scenario("SCN-005")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-AUTH-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_006_suspicious_archive_creation(self):
        """SCN-006: Staged .zip creation triggers SFTM-ARCH-001."""
        res = self.lab.run_scenario("SCN-006")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-ARCH-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_007_off_hours_data_movement(self):
        """SCN-007: 03:30 AM transfer triggers SFTM-TIME-001."""
        res = self.lab.run_scenario("SCN-007")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-TIME-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_scn_008_insecure_tls_protocol_connection(self):
        """SCN-008: Deprecated TLS 1.0 connection triggers SFTM-TLS-001."""
        res = self.lab.run_scenario("SCN-008")
        self.assertEqual(res.status, "PASS", msg=res.failure_reason)
        self.assertEqual(res.expected_rule_id, "SFTM-TLS-001")
        self.assertTrue(res.expected_rule_triggered)

    def test_full_regression_suite_and_coverage_matrix(self):
        """Execute full scenario library (SCN-001 - SCN-008) and generate Markdown coverage matrix."""
        results = self.lab.run_all_scenarios()
        self.assertEqual(len(results), 8)
        
        # Verify 100% pass rate
        for r in results:
            self.assertEqual(r.status, "PASS", f"Scenario {r.scenario_id} failed: {r.failure_reason}")

        md_matrix = self.lab.generate_coverage_matrix_markdown(results)
        self.assertIn("SFTM Adversary Emulation & MITRE ATT&CK Coverage Matrix", md_matrix)
        self.assertIn("SCN-001", md_matrix)
        self.assertIn("SCN-008", md_matrix)
        self.assertIn("100.0%", md_matrix)


if __name__ == "__main__":
    unittest.main()
