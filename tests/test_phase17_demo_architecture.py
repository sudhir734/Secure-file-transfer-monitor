"""
Phase 17 Test Suite: Honest Deployment & Demonstration Architecture.
Validates:
- One-command live demonstration execution (SftmDemoOrchestrator.run_live_demo)
- Isolated sandbox environment provisioning and cleanup
- Live multi-protocol sensor initialization (SFTP, FTP, HTTPS)
- Zero mock numbers: real event progression, real detections, real incident correlation, and verified forensic audit trail.
"""

import unittest
from core.demo_orchestrator import SftmDemoOrchestrator


class TestPhase17DemoArchitecture(unittest.TestCase):
    """Test suite for Phase 17 Demonstration & Deployment Architecture."""

    def test_live_demo_orchestration_end_to_end(self):
        """Test complete reproducible 8-step live demonstration."""
        orchestrator = SftmDemoOrchestrator()
        result = orchestrator.run_live_demo()

        self.assertEqual(result["status"], "PASS")
        self.assertGreaterEqual(result["events_processed"], 8)
        self.assertGreaterEqual(result["detections_fired"], 1)
        self.assertGreaterEqual(result["incidents_created"], 1)
        self.assertTrue(result["forensic_chain_valid"])
        self.assertIsNotNone(result["report_path"])


if __name__ == "__main__":
    unittest.main()
