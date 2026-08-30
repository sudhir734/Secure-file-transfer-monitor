"""
Phase 24 Test Suite: Performance, Scalability & Capacity Benchmarking.
Validates:
- Controlled Load Generator for filesystem, transfer, and detection-heavy event streams.
- Accurate Latency Percentile Computations (P50, P90, P95, P99, Max).
- Real Pipeline Throughput (EPS) and Resource Telemetry (CPU & Memory).
- Breaking Point Analysis and step-by-step load ramping.
- Performance Regression Detection against historical baselines.
"""

import json
import os
import tempfile
import unittest

from config import Config
from core.benchmark_runner import (
    BenchmarkRunner,
    ControlledEventGenerator,
    WorkloadType,
    LatencyDistribution,
    BenchmarkResult,
    ResourceUsage,
)
from database import Database


class TestPhase24PerformanceBenchmarking(unittest.TestCase):
    """Test suite for Phase 24 Performance and Scalability Benchmarking."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sftm_phase24_")
        self.db_path = os.path.join(self.temp_dir.name, "benchmark.db")
        self.config = Config()
        self.config.database.path = self.db_path
        self.config.log.path = os.path.join(self.temp_dir.name, "logs")
        self.config.ensure_dirs()
        self.db = Database(self.db_path)
        self.runner = BenchmarkRunner(config=self.config, db=self.db)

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

    def test_controlled_event_generator_workloads(self):
        """Test generator produces valid, diverse SecurityEvent objects across workload types."""
        ev_fs = ControlledEventGenerator.generate_event(WorkloadType.FILESYSTEM_BURST, 1)
        self.assertEqual(ev_fs.source, "filesystem")
        self.assertEqual(ev_fs.action, "read")
        self.assertTrue(ev_fs.validate(strict=False))

        ev_transfer = ControlledEventGenerator.generate_event(WorkloadType.TRANSFER_BULK, 2)
        self.assertEqual(ev_transfer.source, "sftp_listener")
        self.assertEqual(ev_transfer.protocol, "SFTP")
        self.assertTrue(ev_transfer.validate(strict=False))

        ev_heavy = ControlledEventGenerator.generate_event(WorkloadType.DETECTION_HEAVY, 3)
        self.assertEqual(ev_heavy.filename, ".env")
        self.assertTrue(ev_heavy.metadata.get("has_sensitive_content"))
        self.assertTrue(ev_heavy.validate(strict=False))

    def test_latency_distribution_percentile_math(self):
        """Test accurate calculation of P50, P90, P95, P99, and Max latencies."""
        latencies = [1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0]
        dist = BenchmarkRunner._compute_percentiles(latencies)

        self.assertAlmostEqual(dist.avg_ms, 39.5, delta=1.0)
        self.assertAlmostEqual(dist.min_ms, 1.0)
        self.assertAlmostEqual(dist.max_ms, 200.0)
        self.assertGreater(dist.p95_ms, dist.p50_ms)
        self.assertGreaterEqual(dist.max_ms, dist.p99_ms)

    def test_run_benchmark_measures_real_pipeline_metrics(self):
        """Test calibrated benchmark execution produces verified throughput and resource metrics."""
        result = self.runner.run_benchmark(
            workload=WorkloadType.MIXED,
            total_events=100,
            target_rate_eps=500,
        )

        self.assertEqual(result.events_generated, 100)
        self.assertEqual(result.events_processed, 100)
        self.assertEqual(result.events_dropped, 0)
        self.assertGreater(result.actual_throughput_eps, 0.0)
        self.assertGreater(result.processing_latencies.avg_ms, 0.0)
        self.assertGreater(result.resources.peak_memory_mb, 0.0)
        self.assertGreaterEqual(result.detections_triggered, 1)

    def test_breaking_point_analysis(self):
        """Test load ramp step-by-step to identify breaking point or sustainable capacity."""
        breaking_point = self.runner.find_breaking_point(
            rates=[100, 300],
            events_per_step=50,
        )

        self.assertIn("max_sustainable_rate_eps", breaking_point)
        self.assertIn("bottleneck_cause", breaking_point)
        self.assertEqual(len(breaking_point["step_results"]), 2)

    def test_compare_against_baseline_regression_detection(self):
        """Test automated detection of performance regressions against saved baseline."""
        baseline_file = os.path.join(self.temp_dir.name, "baseline.json")

        # Create baseline with 5ms P95 latency
        base_data = {
            "workload": "mixed",
            "processing_latencies_ms": {"p95_ms": 5.0},
        }
        with open(baseline_file, "w") as f:
            json.dump(base_data, f)

        # 1. Test healthy comparison (6ms P95 = +20%, not a regression)
        curr_healthy = BenchmarkResult(
            workload="mixed",
            target_rate_eps=200,
            events_generated=100,
            events_processed=100,
            events_dropped=0,
            total_duration_sec=0.5,
            actual_throughput_eps=200.0,
            processing_latencies=LatencyDistribution(p95_ms=6.0),
            detection_latencies=LatencyDistribution(),
            database_write_latencies=LatencyDistribution(),
            resources=ResourceUsage(),
            detections_triggered=5,
            incidents_correlated=1,
        )
        comp_healthy = self.runner.compare_against_baseline(curr_healthy, baseline_file=baseline_file)
        self.assertFalse(comp_healthy["is_regression"])
        self.assertEqual(comp_healthy["status"], "PERFORMANCE_HEALTHY")

        # 2. Test regression comparison (30ms P95 = +500%, REGRESSION)
        curr_regressed = BenchmarkResult(
            workload="mixed",
            target_rate_eps=200,
            events_generated=100,
            events_processed=100,
            events_dropped=0,
            total_duration_sec=0.5,
            actual_throughput_eps=200.0,
            processing_latencies=LatencyDistribution(p95_ms=30.0),
            detection_latencies=LatencyDistribution(),
            database_write_latencies=LatencyDistribution(),
            resources=ResourceUsage(),
            detections_triggered=5,
            incidents_correlated=1,
        )
        comp_regressed = self.runner.compare_against_baseline(curr_regressed, baseline_file=baseline_file)
        self.assertTrue(comp_regressed["is_regression"])
        self.assertEqual(comp_regressed["status"], "REGRESSION_DETECTED")


if __name__ == "__main__":
    unittest.main()
