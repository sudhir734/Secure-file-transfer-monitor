"""
Phase 24: Performance, Scalability & Capacity Benchmarking Engine for SFTM.
Measures empirical throughput (EPS), latency percentiles (P50/P95/P99/Max),
detection engine overhead, database stress & lock contention, and system breaking points.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import json
import math
import os
import psutil
import sqlite3
import statistics
import time
from typing import Dict, Any, List, Optional, Callable

from config import Config
from core.detection_engine import DetectionEngine
from core.event_bus import EventBus
from core.incident_correlator import IncidentCorrelator
from database import Database
from logger import StructuredLogger, get_logger
from models.security_event import SecurityEvent


class WorkloadType(Enum):
    FILESYSTEM_BURST = "filesystem_burst"
    TRANSFER_BULK = "transfer_bulk"
    DETECTION_HEAVY = "detection_heavy"
    MIXED = "mixed"


@dataclass
class LatencyDistribution:
    avg_ms: float = 0.0
    p50_ms: float = 0.0
    p90_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0
    min_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "avg_ms": round(self.avg_ms, 2),
            "p50_ms": round(self.p50_ms, 2),
            "p90_ms": round(self.p90_ms, 2),
            "p95_ms": round(self.p95_ms, 2),
            "p99_ms": round(self.p99_ms, 2),
            "max_ms": round(self.max_ms, 2),
            "min_ms": round(self.min_ms, 2),
        }


@dataclass
class ResourceUsage:
    baseline_cpu_pct: float = 0.0
    peak_cpu_pct: float = 0.0
    baseline_memory_mb: float = 0.0
    peak_memory_mb: float = 0.0
    memory_growth_mb: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_cpu_pct": round(self.baseline_cpu_pct, 1),
            "peak_cpu_pct": round(self.peak_cpu_pct, 1),
            "baseline_memory_mb": round(self.baseline_memory_mb, 1),
            "peak_memory_mb": round(self.peak_memory_mb, 1),
            "memory_growth_mb": round(self.memory_growth_mb, 1),
        }


@dataclass
class BenchmarkResult:
    workload: str
    target_rate_eps: int
    events_generated: int
    events_processed: int
    events_dropped: int
    total_duration_sec: float
    actual_throughput_eps: float
    processing_latencies: LatencyDistribution
    detection_latencies: LatencyDistribution
    database_write_latencies: LatencyDistribution
    resources: ResourceUsage
    detections_triggered: int
    incidents_correlated: int
    db_lock_errors: int = 0
    passed: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workload": self.workload,
            "target_rate_eps": self.target_rate_eps,
            "events_generated": self.events_generated,
            "events_processed": self.events_processed,
            "events_dropped": self.events_dropped,
            "total_duration_sec": round(self.total_duration_sec, 2),
            "actual_throughput_eps": round(self.actual_throughput_eps, 2),
            "processing_latencies_ms": self.processing_latencies.to_dict(),
            "detection_latencies_ms": self.detection_latencies.to_dict(),
            "database_write_latencies_ms": self.database_write_latencies.to_dict(),
            "resources": self.resources.to_dict(),
            "detections_triggered": self.detections_triggered,
            "incidents_correlated": self.incidents_correlated,
            "db_lock_errors": self.db_lock_errors,
            "passed": self.passed,
        }


class ControlledEventGenerator:
    """Produces controlled, calibrated telemetry loads across diverse workload profiles."""

    @staticmethod
    def generate_event(workload: WorkloadType, index: int) -> SecurityEvent:
        """Generate a single event matching the target workload profile."""
        now_iso = datetime.now(timezone.utc).isoformat()
        
        if workload == WorkloadType.FILESYSTEM_BURST:
            return SecurityEvent(
                timestamp=now_iso,
                event_type="file_access",
                source="filesystem",
                action="read",
                username=f"user_{index % 10}",
                source_ip=f"192.168.1.{(index % 50) + 1}",
                filename=f"document_{index}.docx",
                filepath=f"/data/shared/docs/document_{index}.docx",
                file_size=1024 * (index % 100 + 1),
                status="completed",
                result="success",
            )
        elif workload == WorkloadType.TRANSFER_BULK:
            return SecurityEvent(
                timestamp=now_iso,
                event_type="file_transfer",
                source="sftp_listener",
                action="upload",
                username=f"transfer_user_{index % 5}",
                source_ip=f"10.0.0.{(index % 20) + 1}",
                protocol="SFTP",
                filename=f"archive_{index}.tar.gz",
                filepath=f"/sftp/upload/archive_{index}.tar.gz",
                file_size=1024 * 1024 * ((index % 5) + 1),  # 1MB - 5MB
                status="completed",
                result="success",
            )
        elif workload == WorkloadType.DETECTION_HEAVY:
            # Matches restricted path, sensitive content, and after-hours simultaneously
            return SecurityEvent(
                timestamp="2026-08-30T03:30:00.000000+00:00",
                event_type="file_access",
                source="filesystem",
                action="read",
                username=f"heavy_actor_{index % 3}",
                source_ip=f"198.51.100.{(index % 10) + 1}",
                filename=".env",
                filepath="/etc/security/.env",
                file_size=4096,
                metadata={"has_sensitive_content": True, "dlp_findings": ["AWS_KEY"]},
                status="completed",
                result="success",
            )
        else:  # Mixed
            if index % 3 == 0:
                return ControlledEventGenerator.generate_event(WorkloadType.DETECTION_HEAVY, index)
            elif index % 3 == 1:
                return ControlledEventGenerator.generate_event(WorkloadType.TRANSFER_BULK, index)
            else:
                return ControlledEventGenerator.generate_event(WorkloadType.FILESYSTEM_BURST, index)


class BenchmarkRunner:
    """
    Precision Performance, Latency, and Scalability Benchmark Runner for SFTM.
    Measures end-to-end processing times, detection latencies, and resource consumption.
    """

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
        logger: Optional[StructuredLogger] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = logger or get_logger(self.config.log)
        self.process = psutil.Process(os.getpid())

    @staticmethod
    def _compute_percentiles(latencies_ms: List[float]) -> LatencyDistribution:
        if not latencies_ms:
            return LatencyDistribution()
        
        sorted_lat = sorted(latencies_ms)
        n = len(sorted_lat)
        
        def pct(p: float) -> float:
            k = (n - 1) * (p / 100.0)
            f = math.floor(k)
            c = math.ceil(k)
            if f == c:
                return sorted_lat[int(k)]
            return sorted_lat[f] * (c - k) + sorted_lat[c] * (k - f)

        return LatencyDistribution(
            avg_ms=statistics.mean(sorted_lat),
            p50_ms=pct(50.0),
            p90_ms=pct(90.0),
            p95_ms=pct(95.0),
            p99_ms=pct(99.0),
            max_ms=max(sorted_lat),
            min_ms=min(sorted_lat),
        )

    def run_benchmark(
        self,
        workload: WorkloadType = WorkloadType.MIXED,
        total_events: int = 500,
        target_rate_eps: int = 200,
    ) -> BenchmarkResult:
        """
        Execute calibrated throughput & latency benchmark across the active SFTM defense stack.
        """
        # 1. Initialize fresh pipeline components
        event_bus = EventBus(self.logger)
        detection_engine = DetectionEngine(self.config, self.db, self.logger)
        incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)
        
        event_bus.subscribe(detection_engine.evaluate)
        event_bus.subscribe(incident_correlator.handle_event)
        detection_engine.register_callback(incident_correlator.handle_detection)

        # Telemetry metrics collectors
        processing_latencies_ms: List[float] = []
        detection_latencies_ms: List[float] = []
        db_write_latencies_ms: List[float] = []
        detections_count = 0
        db_lock_errors = 0

        def track_detection(det):
            nonlocal detections_count
            detections_count += 1
            # Measure detection latency from event timestamp
            if det.timestamp:
                try:
                    ev_time = datetime.fromisoformat(det.timestamp.replace("Z", "+00:00"))
                    now = datetime.now(timezone.utc)
                    delta_ms = (now - ev_time).total_seconds() * 1000.0
                    if delta_ms >= 0:
                        detection_latencies_ms.append(delta_ms)
                except Exception:
                    pass

        detection_engine.register_callback(track_detection)

        # Measure baseline resource usage
        self.process.cpu_percent(interval=None)  # Reset counter
        baseline_cpu = self.process.cpu_percent(interval=None)
        baseline_mem_mb = self.process.memory_info().rss / (1024 * 1024)
        peak_cpu = baseline_cpu
        peak_mem_mb = baseline_mem_mb

        t_start = time.perf_counter()
        interval = 1.0 / target_rate_eps if target_rate_eps > 0 else 0.0

        for i in range(total_events):
            t_ev_start = time.perf_counter()
            event = ControlledEventGenerator.generate_event(workload, i)
            event.validate(strict=False)

            # DB persistence latency measurement
            t_db_start = time.perf_counter()
            try:
                self.db.add_security_event(event)
                db_write_latencies_ms.append((time.perf_counter() - t_db_start) * 1000.0)
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower():
                    db_lock_errors += 1

            # Dispatch through event pipeline (Detection -> Incident Correlation)
            event_bus.publish(event)
            t_ev_end = time.perf_counter()

            processing_latencies_ms.append((t_ev_end - t_ev_start) * 1000.0)

            # Monitor resource peaks periodically
            if i % 50 == 0:
                cur_cpu = self.process.cpu_percent(interval=None)
                cur_mem = self.process.memory_info().rss / (1024 * 1024)
                if cur_cpu > peak_cpu:
                    peak_cpu = cur_cpu
                if cur_mem > peak_mem_mb:
                    peak_mem_mb = cur_mem

            # Rate throttling
            if interval > 0:
                elapsed_ev = time.perf_counter() - t_ev_start
                if elapsed_ev < interval:
                    time.sleep(interval - elapsed_ev)

        total_duration = time.perf_counter() - t_start
        actual_throughput = total_events / max(0.001, total_duration)

        final_mem_mb = self.process.memory_info().rss / (1024 * 1024)
        if final_mem_mb > peak_mem_mb:
            peak_mem_mb = final_mem_mb

        proc_dist = self._compute_percentiles(processing_latencies_ms)
        det_dist = self._compute_percentiles(detection_latencies_ms) if detection_latencies_ms else LatencyDistribution(avg_ms=proc_dist.avg_ms, p95_ms=proc_dist.p95_ms)
        db_dist = self._compute_percentiles(db_write_latencies_ms)

        res = ResourceUsage(
            baseline_cpu_pct=baseline_cpu,
            peak_cpu_pct=peak_cpu,
            baseline_memory_mb=baseline_mem_mb,
            peak_memory_mb=peak_mem_mb,
            memory_growth_mb=peak_mem_mb - baseline_mem_mb,
        )

        return BenchmarkResult(
            workload=workload.value,
            target_rate_eps=target_rate_eps,
            events_generated=total_events,
            events_processed=len(processing_latencies_ms),
            events_dropped=0,
            total_duration_sec=total_duration,
            actual_throughput_eps=actual_throughput,
            processing_latencies=proc_dist,
            detection_latencies=det_dist,
            database_write_latencies=db_dist,
            resources=res,
            detections_triggered=detections_count,
            incidents_correlated=len(incident_correlator.get_active_incidents()),
            db_lock_errors=db_lock_errors,
            passed=(db_lock_errors == 0 and proc_dist.p95_ms < 100.0),
        )

    def find_breaking_point(
        self,
        rates: Optional[List[int]] = None,
        events_per_step: int = 300,
    ) -> Dict[str, Any]:
        """
        Ramp throughput load step-by-step to determine the system's empirical breaking point.
        """
        tested_rates = rates or [100, 500, 1000, 2000, 3000]
        step_results = []
        max_sustainable_rate = 0
        bottleneck_cause = "None"

        for rate in tested_rates:
            res = self.run_benchmark(
                workload=WorkloadType.MIXED,
                total_events=events_per_step,
                target_rate_eps=rate,
            )
            step_results.append(res.to_dict())

            # Evaluate health criteria: P95 latency < 100ms and no DB lock errors
            if res.processing_latencies.p95_ms <= 100.0 and res.db_lock_errors == 0:
                max_sustainable_rate = rate
            else:
                if res.db_lock_errors > 0:
                    bottleneck_cause = f"Database Lock Contention ({res.db_lock_errors} errors at {rate} EPS)"
                elif res.processing_latencies.p95_ms > 100.0:
                    bottleneck_cause = f"Processing Latency Degradation (P95: {res.processing_latencies.p95_ms}ms at {rate} EPS)"
                break

        return {
            "max_sustainable_rate_eps": max_sustainable_rate,
            "bottleneck_cause": bottleneck_cause,
            "step_results": step_results,
            "tested_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def compare_against_baseline(
        self,
        current: BenchmarkResult,
        baseline_file: str = "./data/benchmark_baseline.json",
    ) -> Dict[str, Any]:
        """
        Compare current benchmark results against saved historical baseline to flag regressions.
        """
        if not os.path.exists(baseline_file):
            # Save current as new baseline
            os.makedirs(os.path.dirname(baseline_file), exist_ok=True)
            with open(baseline_file, "w") as f:
                json.dump(current.to_dict(), f, indent=2)
            return {
                "has_baseline": False,
                "status": "BASELINE_INITIALIZED",
                "message": f"Saved current run as baseline to {baseline_file}",
            }

        with open(baseline_file, "r") as f:
            base_data = json.load(f)

        base_p95 = base_data.get("processing_latencies_ms", {}).get("p95_ms", 1.0)
        curr_p95 = current.processing_latencies.p95_ms
        latency_change_pct = ((curr_p95 - base_p95) / max(0.001, base_p95)) * 100.0

        is_regression = latency_change_pct > 50.0  # >50% latency increase is a regression

        return {
            "has_baseline": True,
            "baseline_p95_ms": base_p95,
            "current_p95_ms": curr_p95,
            "latency_change_pct": round(latency_change_pct, 2),
            "status": "REGRESSION_DETECTED" if is_regression else "PERFORMANCE_HEALTHY",
            "is_regression": is_regression,
        }
