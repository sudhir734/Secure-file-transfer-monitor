"""
Phase 8 Test Suite: Evidence-Backed MITRE ATT&CK Detection Coverage Matrix.
Validates:
- Real technique-to-rule mapping
- Explicit CoverageState progression: IMPLEMENTED -> TESTED -> VALIDATED / FAILED
- Honest coverage metrics calculations (Implemented %, Tested %, Validated %)
- Zero fake coverage numbers (untested techniques remain NOT_IMPLEMENTED / TESTED).
"""

import unittest
from core.mitre_mapper import MitreMatrix, CoverageState
from purple_team.models import PurpleResult


class TestPhase8MitreCoverageMatrix(unittest.TestCase):
    """Test suite for Phase 8 MITRE ATT&CK Coverage Matrix."""

    def test_coverage_evaluation_with_validated_results(self):
        """Test coverage calculation when Purple Team results are fed into the matrix."""
        # Simulated Purple Team results
        r1 = PurpleResult(
            scenario_id="PT-002",
            mitre_technique="T1048.003",
            result="PASS",
            detected=True,
        )
        r2 = PurpleResult(
            scenario_id="PT-003",
            mitre_technique="T1110.001",
            result="PASS",
            detected=True,
        )
        r3 = PurpleResult(
            scenario_id="PT-004",
            mitre_technique="T1083",
            result="FAIL",
            detected=False,
        )

        coverage = MitreMatrix.evaluate_coverage(purple_results=[r1, r2, r3])

        self.assertEqual(coverage["total_mapped_techniques"], 6)
        self.assertEqual(coverage["implemented_count"], 6)
        self.assertEqual(coverage["tested_count"], 3)
        self.assertEqual(coverage["validated_count"], 2)  # T1048.003 & T1110.001
        self.assertEqual(coverage["failed_count"], 1)     # T1083 failed

        self.assertGreater(coverage["implemented_coverage_pct"], 0.0)
        self.assertGreater(coverage["validated_coverage_pct"], 0.0)

        # Verify individual technique records
        matrix = {r["technique_id"]: r for r in coverage["matrix"]}
        self.assertEqual(matrix["T1048.003"]["validation_status"], CoverageState.VALIDATED.value)
        self.assertEqual(matrix["T1110.001"]["validation_status"], CoverageState.VALIDATED.value)
        self.assertEqual(matrix["T1083"]["validation_status"], CoverageState.FAILED.value)
        self.assertEqual(matrix["T1560.001"]["validation_status"], CoverageState.IMPLEMENTED.value)

    def test_untested_matrix_reports_zero_validated_coverage_honestly(self):
        """Test matrix reports 0% validated coverage when no tests have executed (Zero Fake Coverage)."""
        coverage = MitreMatrix.evaluate_coverage(purple_results=[])
        self.assertEqual(coverage["validated_count"], 0)
        self.assertEqual(coverage["validated_coverage_pct"], 0.0)
        self.assertEqual(coverage["tested_count"], 0)


if __name__ == "__main__":
    unittest.main()
