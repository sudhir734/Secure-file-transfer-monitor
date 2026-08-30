"""
Detection Engineering Regression Testing Framework for SFTM.
Executes positive, negative, and threshold boundary test cases against detection rules
to guarantee that rule modifications or new code changes never silently break security coverage.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Dict, Any, List, Optional, Tuple

from config import Config
from database import Database
from logger import get_logger
from core.detection_engine import DetectionEngine
from models.security_event import SecurityEvent
from models.detection_rule import Detection


class TestCaseType(str, Enum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    BOUNDARY = "BOUNDARY"


@dataclass
class DetectionTestCase:
    """Represents an individual detection regression test scenario."""
    test_id: str
    rule_id: str
    test_type: TestCaseType
    description: str
    input_events: List[SecurityEvent]
    expected_detected: bool
    expected_severity: Optional[str] = None
    expected_mitre_technique: Optional[str] = None


@dataclass
class TestCaseResult:
    """Outcome of a single regression test case execution."""
    test_id: str
    rule_id: str
    test_type: str
    passed: bool
    expected_detected: bool
    actual_detected: bool
    expected_severity: Optional[str]
    actual_severity: Optional[str]
    expected_mitre: Optional[str]
    actual_mitre: Optional[str]
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "test_id": self.test_id,
            "rule_id": self.rule_id,
            "test_type": self.test_type,
            "passed": self.passed,
            "expected_detected": self.expected_detected,
            "actual_detected": self.actual_detected,
            "expected_severity": self.expected_severity,
            "actual_severity": self.actual_severity,
            "expected_mitre": self.expected_mitre,
            "actual_mitre": self.actual_mitre,
            "error_message": self.error_message,
        }


@dataclass
class RegressionReport:
    """Summary report of a full detection regression test run."""
    total_tests: int = 0
    passed_tests: int = 0
    failed_tests: int = 0
    pass_rate_pct: float = 0.0
    results: List[TestCaseResult] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_tests": self.total_tests,
            "passed_tests": self.passed_tests,
            "failed_tests": self.failed_tests,
            "pass_rate_pct": self.pass_rate_pct,
            "timestamp": self.timestamp,
            "results": [r.to_dict() for r in self.results],
        }


class DetectionRegressionRunner:
    """
    Executes detection regression suites and verifies rule fidelity.
    """

    def __init__(self, config: Optional[Config] = None, db: Optional[Database] = None):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = get_logger(self.config.log)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)

    def run_test_case(self, test: DetectionTestCase) -> TestCaseResult:
        """Run a single test case through a clean DetectionEngine instance."""
        self.detection_engine.clear_state()
        observed_detections: List[Detection] = []

        # Stream all input events in chronological order
        for event in test.input_events:
            dets = self.detection_engine.evaluate(event)
            observed_detections.extend(dets)

        # Find matching detections for the target rule_id
        matched = [d for d in observed_detections if d.rule_id == test.rule_id]
        actual_detected = len(matched) > 0
        actual_sev = matched[0].severity if actual_detected else None
        actual_mitre = matched[0].mitre_technique if actual_detected else None

        # Check pass criteria
        passed = True
        err = None

        if actual_detected != test.expected_detected:
            passed = False
            err = f"Detection mismatch: expected {test.expected_detected}, got {actual_detected}"
        elif test.expected_detected and test.expected_severity and actual_sev != test.expected_severity:
            passed = False
            err = f"Severity mismatch: expected {test.expected_severity}, got {actual_sev}"
        elif test.expected_detected and test.expected_mitre_technique and actual_mitre != test.expected_mitre_technique:
            passed = False
            err = f"MITRE mismatch: expected {test.expected_mitre_technique}, got {actual_mitre}"

        return TestCaseResult(
            test_id=test.test_id,
            rule_id=test.rule_id,
            test_type=test.test_type.value,
            passed=passed,
            expected_detected=test.expected_detected,
            actual_detected=actual_detected,
            expected_severity=test.expected_severity,
            actual_severity=actual_sev,
            expected_mitre=test.expected_mitre_technique,
            actual_mitre=actual_mitre,
            error_message=err,
        )

    def run_suite(self, test_cases: List[DetectionTestCase]) -> RegressionReport:
        """Execute full regression suite and return structured report."""
        report = RegressionReport(total_tests=len(test_cases))
        for t in test_cases:
            res = self.run_test_case(t)
            report.results.append(res)
            if res.passed:
                report.passed_tests += 1
            else:
                report.failed_tests += 1

        report.pass_rate_pct = round((report.passed_tests / report.total_tests) * 100, 1) if report.total_tests > 0 else 0.0
        return report
