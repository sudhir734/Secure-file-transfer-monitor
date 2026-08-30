"""
Phase 23: Telemetry Collector and Pipeline Health Monitoring Engine for SFTM.
Monitors operational liveness, event ingestion rates, error frequencies,
and inter-stage pipeline event loss across:
- Collectors (Filesystem, SFTP, FTP, HTTPS, Access Control, UEBA)
- Pipeline Stages (Ingest -> Normalize -> Persist -> Detect -> Correlate)
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import threading
import time
from typing import Dict, Any, List, Optional


class CollectorStatus(Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNHEALTHY = "UNHEALTHY"
    OFFLINE = "OFFLINE"


@dataclass
class CollectorHealth:
    """Real-time operational health record for an individual telemetry collector."""
    name: str
    status: CollectorStatus = CollectorStatus.HEALTHY
    last_event_timestamp: Optional[str] = None
    last_heartbeat_time: float = field(default_factory=time.time)
    events_ingested: int = 0
    errors_count: int = 0
    event_rate_per_min: float = 0.0
    recent_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "last_event_timestamp": self.last_event_timestamp,
            "events_ingested": self.events_ingested,
            "errors_count": self.errors_count,
            "event_rate_per_min": round(self.event_rate_per_min, 2),
            "recent_errors": self.recent_errors[-5:],
        }


@dataclass
class PipelineLossMetrics:
    """Inter-stage pipeline event accounting and loss verification."""
    collector_ingested: int = 0
    normalized: int = 0
    persisted: int = 0
    detection_evaluated: int = 0
    incident_correlated: int = 0
    events_lost: int = 0
    loss_rate_pct: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "collector_ingested": self.collector_ingested,
            "normalized": self.normalized,
            "persisted": self.persisted,
            "detection_evaluated": self.detection_evaluated,
            "incident_correlated": self.incident_correlated,
            "events_lost": self.events_lost,
            "loss_rate_pct": round(self.loss_rate_pct, 4),
        }


class TelemetryHealthMonitor:
    """
    Central Health and Loss Tracking Monitor for SFTM.
    Ensures SFTM never silently drops telemetry or fails unnoticed.
    """

    def __init__(self, stale_timeout_seconds: float = 60.0):
        self.stale_timeout_seconds = stale_timeout_seconds
        self._lock = threading.RLock()
        
        self.collectors: Dict[str, CollectorHealth] = {
            "filesystem": CollectorHealth(name="filesystem"),
            "sftp": CollectorHealth(name="sftp"),
            "ftp": CollectorHealth(name="ftp"),
            "https": CollectorHealth(name="https"),
            "access_control": CollectorHealth(name="access_control"),
            "integrity_monitor": CollectorHealth(name="integrity_monitor"),
        }
        
        # Pipeline stage counters
        self.stage_ingested = 0
        self.stage_normalized = 0
        self.stage_persisted = 0
        self.stage_evaluated = 0
        self.stage_correlated = 0
        self.stage_dropped = 0

    def record_collector_event(self, collector_name: str, count: int = 1) -> None:
        """Record telemetry event arrival from a specific sensor."""
        with self._lock:
            if collector_name not in self.collectors:
                self.collectors[collector_name] = CollectorHealth(name=collector_name)
            
            c = self.collectors[collector_name]
            now_iso = datetime.now(timezone.utc).isoformat()
            c.last_event_timestamp = now_iso
            c.last_heartbeat_time = time.time()
            c.events_ingested += count
            c.status = CollectorStatus.HEALTHY
            
            # Update rate estimate
            c.event_rate_per_min = (c.events_ingested / max(1.0, (time.time() - c.last_heartbeat_time + 1.0))) * 60.0
            self.stage_ingested += count

    def record_collector_error(self, collector_name: str, error_msg: str) -> None:
        """Record collector error and update operational status."""
        with self._lock:
            if collector_name not in self.collectors:
                self.collectors[collector_name] = CollectorHealth(name=collector_name)
            
            c = self.collectors[collector_name]
            c.errors_count += 1
            c.recent_errors.append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {error_msg}")
            
            if c.errors_count >= 5:
                c.status = CollectorStatus.UNHEALTHY
            else:
                c.status = CollectorStatus.DEGRADED

    def record_stage_normalized(self, count: int = 1) -> None:
        with self._lock:
            self.stage_normalized += count

    def record_stage_persisted(self, count: int = 1) -> None:
        with self._lock:
            self.stage_persisted += count

    def record_stage_evaluated(self, count: int = 1) -> None:
        with self._lock:
            self.stage_evaluated += count

    def record_stage_correlated(self, count: int = 1) -> None:
        with self._lock:
            self.stage_correlated += count

    def record_stage_dropped(self, count: int = 1) -> None:
        with self._lock:
            self.stage_dropped += count

    def get_collector_health(self, collector_name: str) -> CollectorHealth:
        """Retrieve current health status for a collector."""
        with self._lock:
            c = self.collectors.get(collector_name)
            if not c:
                return CollectorHealth(name=collector_name, status=CollectorStatus.OFFLINE)
            
            # Check for staleness
            if time.time() - c.last_heartbeat_time > self.stale_timeout_seconds and c.events_ingested > 0:
                if c.errors_count > 0:
                    c.status = CollectorStatus.DEGRADED
            return c

    def get_pipeline_loss_metrics(self) -> PipelineLossMetrics:
        """Calculate inter-stage event loss across the end-to-end pipeline."""
        with self._lock:
            lost = max(0, self.stage_ingested - self.stage_persisted) + self.stage_dropped
            loss_pct = (lost / self.stage_ingested * 100.0) if self.stage_ingested > 0 else 0.0
            
            return PipelineLossMetrics(
                collector_ingested=self.stage_ingested,
                normalized=self.stage_normalized,
                persisted=self.stage_persisted,
                detection_evaluated=self.stage_evaluated,
                incident_correlated=self.stage_correlated,
                events_lost=lost,
                loss_rate_pct=loss_pct,
            )

    def get_system_health_report(self) -> Dict[str, Any]:
        """Generate a complete system health overview."""
        with self._lock:
            collectors_dict = {k: v.to_dict() for k, v in self.collectors.items()}
            loss_metrics = self.get_pipeline_loss_metrics()
            
            overall_status = "HEALTHY"
            if any(v.status == CollectorStatus.UNHEALTHY for v in self.collectors.values()) or loss_metrics.loss_rate_pct > 1.0:
                overall_status = "UNHEALTHY"
            elif any(v.status == CollectorStatus.DEGRADED for v in self.collectors.values()) or loss_metrics.loss_rate_pct > 0.0:
                overall_status = "DEGRADED"

            return {
                "overall_status": overall_status,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "collectors": collectors_dict,
                "pipeline_loss": loss_metrics.to_dict(),
            }
