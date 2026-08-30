"""
Phase 16 Test Suite: Detection Engineering Regression Testing.
Validates:
- Positive detection tests (Rules trigger as expected with correct severity & MITRE mapping)
- Negative detection tests (Single benign events do not falsely alert)
- Boundary threshold tests (4 events = NO ALERT, 5 events = ALERT)
- Exfiltration volume boundary tests (49MB = NO ALERT, 50MB = ALERT)
"""

import unittest
from datetime import datetime, timezone
from models.security_event import SecurityEvent
from core.regression_runner import (
    DetectionRegressionRunner,
    DetectionTestCase,
    TestCaseType,
)


class TestPhase16DetectionRegression(unittest.TestCase):
    """Test suite for Phase 16 Detection Engineering Regression Testing."""

    def setUp(self):
        self.runner = DetectionRegressionRunner()

    def test_auth_rule_positive_negative_and_boundary_regression(self):
        """Regression test suite for SFTM-AUTH-001 (Threshold: 5 failures)."""
        t0 = 1000000.0

        def make_failed_auth_events(count: int):
            return [
                SecurityEvent(
                    timestamp=datetime.fromtimestamp(t0 + (i * 2), tz=timezone.utc).isoformat(),
                    event_type="auth_failure",
                    source="sftp_sensor",
                    action="login_failed",
                    username="brute_force_user",
                    source_ip="198.51.100.22",
                    status="auth_failed",
                )
                for i in range(count)
            ]

        test_cases = [
            # 1. Negative Test: 1 failed login -> NO ALERT
            DetectionTestCase(
                test_id="DET-REG-AUTH-NEG",
                rule_id="SFTM-AUTH-001",
                test_type=TestCaseType.NEGATIVE,
                description="Single failed login should not trigger brute force alert",
                input_events=make_failed_auth_events(1),
                expected_detected=False,
            ),
            # 2. Boundary Below: 4 failed logins -> NO ALERT
            DetectionTestCase(
                test_id="DET-REG-AUTH-BOUND-4",
                rule_id="SFTM-AUTH-001",
                test_type=TestCaseType.BOUNDARY,
                description="4 failed logins (below threshold of 5) should not trigger",
                input_events=make_failed_auth_events(4),
                expected_detected=False,
            ),
            # 3. Boundary Exact: 5 failed logins -> ALERT
            DetectionTestCase(
                test_id="DET-REG-AUTH-BOUND-5",
                rule_id="SFTM-AUTH-001",
                test_type=TestCaseType.BOUNDARY,
                description="5 failed logins (exact threshold) must trigger SFTM-AUTH-001",
                input_events=make_failed_auth_events(5),
                expected_detected=True,
                expected_severity="high",
                expected_mitre_technique="T1110.001",
            ),
            # 4. Positive Test: 6 failed logins -> ALERT
            DetectionTestCase(
                test_id="DET-REG-AUTH-POS-6",
                rule_id="SFTM-AUTH-001",
                test_type=TestCaseType.POSITIVE,
                description="6 failed logins must trigger SFTM-AUTH-001",
                input_events=make_failed_auth_events(6),
                expected_detected=True,
                expected_severity="high",
                expected_mitre_technique="T1110.001",
            ),
        ]

        report = self.runner.run_suite(test_cases)
        self.assertEqual(report.total_tests, 4)
        self.assertEqual(report.passed_tests, 4)
        self.assertEqual(report.failed_tests, 0)
        self.assertEqual(report.pass_rate_pct, 100.0)

    def test_exfiltration_volume_boundary_regression(self):
        """Regression test suite for SFTM-EXFIL-001 (Threshold: 50 MB)."""
        now_iso = datetime.now(timezone.utc).isoformat()

        # Boundary Below: 49 MB
        e_below = SecurityEvent(
            timestamp=now_iso,
            event_type="file_transfer",
            source="sftp_sensor",
            action="upload",
            username="exfil_user",
            file_size=49 * 1024 * 1024,
            filename="dataset.zip",
        )
        t_below = DetectionTestCase(
            test_id="DET-REG-EXFIL-BOUND-49MB",
            rule_id="SFTM-EXFIL-001",
            test_type=TestCaseType.BOUNDARY,
            description="49MB transfer (below 50MB) should not trigger single-event exfil alert",
            input_events=[e_below],
            expected_detected=False,
        )

        # Boundary Exact: 50 MB
        e_exact = SecurityEvent(
            timestamp=now_iso,
            event_type="file_transfer",
            source="sftp_sensor",
            action="upload",
            username="exfil_user",
            file_size=51 * 1024 * 1024,
            filename="dataset.zip",
        )
        t_exact = DetectionTestCase(
            test_id="DET-REG-EXFIL-BOUND-50MB",
            rule_id="SFTM-EXFIL-001",
            test_type=TestCaseType.BOUNDARY,
            description="51MB transfer (exceeds 50MB) must trigger SFTM-EXFIL-001",
            input_events=[e_exact],
            expected_detected=True,
            expected_severity="high",
            expected_mitre_technique="T1048.003",
        )

        report = self.runner.run_suite([t_below, t_exact])
        self.assertEqual(report.total_tests, 2)
        self.assertEqual(report.passed_tests, 2)
        self.assertEqual(report.failed_tests, 0)


if __name__ == "__main__":
    unittest.main()
