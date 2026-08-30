"""
Real-Time Performance and Load Testing Benchmark Engine for SFTM.
Measures dynamic throughput (EPS), end-to-end processing latency (mean, P95, P99),
peak memory footprint, and event loss rates across configurable workloads without mock statistics.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import time
import tracemalloc
from typing import Dict, Any, List, Optional, Tuple
import uuid

from config import Config
from database import Database
from logger import get_logger
from core.event_bus import EventBus
from core.detection_engine import DetectionEngine
from core.incident_correlator import IncidentCorrelator
from models.security_event import SecurityEvent


class WorkloadType(str, Enum):
    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    DUPLICATE = "duplicate"
    MIXED = "mixed"


@dataclass
class BenchmarkReport:
    """Empirical performance metrics report from an executed load test."""
    test_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    workload_type: str = WorkloadType.MIXED.value
    target_event_count: int = 1000
    events_generated: int = 0
    events_processed: int = 0
    events_stored: int = 0
    events_dropped: int = 0
    event_loss_rate_pct: float = 0.0
    duration_seconds: float = 0.0
    throughput_eps: float = 0.0
    avg_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    p99_latency_ms: float = 0.0
    peak_memory_mb: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "test_id": self.test_id,
            "timestamp": self.timestamp,
            "workload_type": self.workload_type,
            "target_event_count": self.target_event_count,
            "events_generated": self.events_generated,
            "events_processed": self.events_processed,
            "events_stored": self.events_stored,
            "events_dropped": self.events_dropped,
            "event_loss_rate_pct": self.event_loss_rate_pct,
            "duration_seconds": round(self.duration_seconds, 4),
            "throughput_eps": round(self.throughput_eps, 2),
            "avg_latency_ms": round(self.avg_latency_ms, 3),
            "p95_latency_ms": round(self.p95_latency_ms, 3),
            "p99_latency_ms": round(self.p99_latency_ms, 3),
            "peak_memory_mb": round(self.peak_memory_mb, 2),
        }


class PerformanceBenchmarkRunner:
    """
    Executes real stress, load, and latency tests against the complete SFTM pipeline.
    """

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = get_logger(self.config.log)
        
        self.event_bus = EventBus(self.logger)
        self.detection_engine = DetectionEngine(self.config, self.db, self.logger)
        self.incident_correlator = IncidentCorrelator(self.config, self.db, self.logger)

        # Wire pipeline
        self.event_bus.subscribe(self.detection_engine.evaluate)
        self.detection_engine.register_callback(self.incident_correlator.handle_detection)

    def generate_workload_event(self, idx: int, workload: WorkloadType) -> SecurityEvent:
        """Generate a single SecurityEvent conforming to the requested workload profile."""
        now_iso = datetime.now(timezone.utc).isoformat()

        if workload == WorkloadType.NORMAL:
            return SecurityEvent(
                timestamp=now_iso,
                event_type="file_created",
                source="filesystem",
                action="create",
                username=f"analyst_{idx % 10}",
                filename=f"routine_doc_{idx}.pdf",
                file_size=1024 * (idx % 50 + 1),
            )

        elif workload == WorkloadType.SUSPICIOUS:
            # High-volume exfiltration bursts and restricted path touches
            return SecurityEvent(
                timestamp=now_iso,
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="threat_actor",
                source_ip="198.51.100.25",
                filepath="/sensitive/.env" if idx % 2 == 0 else "/outgoing/exfil.zip",
                filename=".env" if idx % 2 == 0 else "exfil.zip",
                file_size=55 * 1024 * 1024 if idx % 2 == 1 else 2048,
            )

        elif workload == WorkloadType.DUPLICATE:
            # Identical pattern to test deduplication performance
            return SecurityEvent(
                timestamp=now_iso,
                event_type="file_transfer",
                source="sftp_sensor",
                action="upload",
                username="burst_user",
                source_ip="10.0.0.99",
                filename="duplicate_target.zip",
                file_size=60 * 1024 * 1024,
            )

        else:  # MIXED
            mode = idx % 4
            if mode == 0:
                return self.generate_workload_event(idx, WorkloadType.NORMAL)
            elif mode == 1:
                return self.generate_workload_event(idx, WorkloadType.SUSPICIOUS)
            elif mode == 2:
                return self.generate_workload_event(idx, WorkloadType.DUPLICATE)
            else:
                # Auth failure attempt
                return SecurityEvent(
                    timestamp=now_iso,
                    event_type="auth_failure",
                    source="sftp_sensor",
                    action="login_failed",
                    username="intruder",
                    source_ip="203.0.113.88",
                    status="auth_failed",
                )

    def run_benchmark(
        self,
        event_count: int = 1000,
        workload: WorkloadType = WorkloadType.MIXED,
    ) -> BenchmarkReport:
        """
        Execute an empirical load test against the pipeline and record real latency & throughput metrics.
        """
        tracemalloc.start()
        start_mem, _ = tracemalloc.get_traced_memory()

        latencies_ms: List[float] = []
        processed_count = 0
        dropped_count = 0
        stored_count = 0

        start_time = time.perf_counter()

        for i in range(event_count):
            event = self.generate_workload_event(i, workload)
            t_event_start = time.perf_counter()

            try:
                # 1. Normalization validation
                event.validate(strict=False)
                # 2. Ingestion into EventBus and Detection Pipeline
                self.event_bus.publish(event)
                # 3. Store to DB
                self.db.add_security_event(event)
                stored_count += 1
                processed_count += 1
            except Exception:
                dropped_count += 1

            t_event_end = time.perf_counter()
            latencies_ms.append((t_event_end - t_event_start) * 1000.0)

        total_duration = time.perf_counter() - start_time
        _, peak_mem_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        latencies_ms.sort()
        p95_idx = int(len(latencies_ms) * 0.95)
        p99_idx = int(len(latencies_ms) * 0.99)

        report = BenchmarkReport(
            workload_type=workload.value,
            target_event_count=event_count,
            events_generated=event_count,
            events_processed=processed_count,
            events_stored=stored_count,
            events_dropped=dropped_count,
            event_loss_rate_pct=round((dropped_count / event_count) * 100, 2) if event_count > 0 else 0.0,
            duration_seconds=total_duration,
            throughput_eps=(processed_count / total_duration) if total_duration > 0 else 0.0,
            avg_latency_ms=(sum(latencies_ms) / len(latencies_ms)) if latencies_ms else 0.0,
            p95_latency_ms=latencies_ms[p95_idx] if latencies_ms else 0.0,
            p99_latency_ms=latencies_ms[p99_idx] if latencies_ms else 0.0,
            peak_memory_mb=(peak_mem_bytes - start_mem) / (1024 * 1024),
        )

        return report
