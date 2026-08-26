"""
Unit tests for UebaEngine and dynamic statistical baselining.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.ueba_engine import UebaEngine, UebaProfile
from models.security_event import SecurityEvent


class TestUebaEngine(unittest.TestCase):
    """Test suite for UEBA statistical profiling."""

    def test_ueba_statistical_anomaly_z_score(self):
        """Verify normal transfers build baseline, and a massive transfer triggers Z > 3.0."""
        engine = UebaEngine(z_score_threshold=3.0)
        user = "alice_analyst"

        # Baseline: 10 transfers averaging around 100 KB (100,000 bytes) with small variance
        normal_sizes = [95000, 105000, 100000, 98000, 102000, 100000, 99000, 101000, 97000, 103000]
        for size in normal_sizes:
            ev = SecurityEvent(username=user, file_size=size)
            result = engine.evaluate_event(ev)
            self.assertFalse(result["is_volumetric_anomaly"])

        # Check baseline properties
        profile = engine.get_or_create_profile(user)
        self.assertAlmostEqual(profile.mean_size, 100000.0, delta=2000)
        self.assertLess(profile.std_dev_size, 5000)

        # Anomaly event: 50 MB (50,000,000 bytes) -> massive deviation from 100 KB
        anomaly_event = SecurityEvent(username=user, file_size=50 * 1024 * 1024)
        anomaly_res = engine.evaluate_event(anomaly_event)

        self.assertTrue(anomaly_res["is_volumetric_anomaly"])
        self.assertTrue(anomaly_res["is_anomaly"])
        self.assertGreater(anomaly_res["z_score"], 3.0)


if __name__ == "__main__":
    unittest.main()
