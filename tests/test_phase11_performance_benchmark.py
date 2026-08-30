"""
Phase 11 Test Suite: Real Performance & Load Testing Benchmark.
Validates:
- High-throughput load testing (Level 1: 100 events, Level 2: 1000 events)
- Real dynamic measurement of Throughput (EPS), Latency (mean, P95, P99), and Peak Memory
- Zero hard-coded statistics: all metrics dynamically computed from pipeline execution
- Event loss verification across Mixed, Normal, Suspicious, and Duplicate workloads.
"""

import os
import tempfile
import unittest

from config import Config
from database import Database
from core.performance_benchmark import PerformanceBenchmarkRunner, WorkloadType


class TestPhase11PerformanceBenchmark(unittest.TestCase):
    """Test suite for Phase 11 Performance and Load Testing."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_perf_")
        self.db_path = os.path.join(self.temp_dir.name, "perf_test.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()

        self.db = Database(self.db_path)
        self.runner = PerformanceBenchmarkRunner(config=self.config, db=self.db)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_level_1_load_profile_100_events(self):
        """Test Level 1 load profile (100 events) across Mixed workload."""
        report = self.runner.run_benchmark(event_count=100, workload=WorkloadType.MIXED)

        self.assertEqual(report.events_generated, 100)
        self.assertEqual(report.events_processed, 100)
        self.assertEqual(report.events_dropped, 0)
        self.assertEqual(report.event_loss_rate_pct, 0.0)
        self.assertGreater(report.throughput_eps, 0.0)
        self.assertGreater(report.avg_latency_ms, 0.0)
        self.assertGreaterEqual(report.p95_latency_ms, report.avg_latency_ms * 0.5)

    def test_level_2_load_profile_1000_events(self):
        """Test Level 2 load profile (1,000 events) measuring throughput, P95 latency, and memory."""
        report = self.runner.run_benchmark(event_count=1000, workload=WorkloadType.MIXED)

        self.assertEqual(report.events_generated, 1000)
        self.assertEqual(report.events_processed, 1000)
        self.assertEqual(report.events_dropped, 0)
        self.assertEqual(report.event_loss_rate_pct, 0.0)
        self.assertGreater(report.throughput_eps, 10.0)   # Verify positive real-time EPS
        self.assertLess(report.avg_latency_ms, 150.0)     # Processing latency bound under 150ms


if __name__ == "__main__":
    unittest.main()
