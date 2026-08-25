"""
Unit tests for MITRE ATT&CK Matrix mapping and coverage evaluation.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.mitre_mapper import MitreMatrix, MitreTechnique


class TestMitreMatrixMapper(unittest.TestCase):
    """Test suite for MitreMatrix and ATT&CK mapping functionality."""

    def test_matrix_structure_and_technique_retrieval(self):
        """Verify all standard techniques are defined with descriptions and data sources."""
        tactics = MitreMatrix.get_all_tactics()
        self.assertIn("Discovery", tactics)
        self.assertIn("Exfiltration", tactics)
        self.assertIn("Credential Access", tactics)
        self.assertIn("Impact", tactics)

        tech = MitreMatrix.get_technique("T1048.003")
        self.assertIsNotNone(tech)
        self.assertEqual(tech.name, "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted/Non-C2 Protocol")
        self.assertEqual(tech.tactic, "Exfiltration")
        self.assertGreaterEqual(len(tech.data_sources), 1)

    def test_evaluate_coverage_calculation(self):
        """Verify coverage percentage and gap calculation."""
        # Simulated monitored techniques
        monitored = ["T1083", "T1048.003", "T1565.001", "T1110.001"]
        observed = {"T1083": 3, "T1048.003": 5}

        coverage = MitreMatrix.evaluate_coverage(monitored, observed)

        self.assertEqual(coverage["monitored_techniques_count"], 4)
        self.assertGreater(coverage["coverage_percentage"], 0.0)
        self.assertIn("tactics_breakdown", coverage)
        self.assertIn("gaps", coverage)

        # Check Discovery tactic coverage breakdown
        discovery_cov = coverage["tactics_breakdown"]["Discovery"]
        self.assertEqual(discovery_cov["covered_techniques"], 1)
        self.assertEqual(discovery_cov["techniques"][0]["observed_detections"], 3)


if __name__ == "__main__":
    unittest.main()
