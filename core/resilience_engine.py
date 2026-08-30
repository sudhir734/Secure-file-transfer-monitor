"""
Phase 23: Resilience, Backpressure Management, and Failure-Tolerant Event Queue for SFTM.
Guarantees system continuity under:
- Queue overflow and sudden telemetry spikes (10,000+ eps)
- Database locks / busy concurrency errors (Exponential backoff retry)
- Poison pills / malformed event payloads (Dead-letter quarantine)
- Unhandled collector exceptions (Fail-safe isolation)
"""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import queue
import sqlite3
import threading
import time
from typing import Dict, Any, List, Optional, Callable

from logger import StructuredLogger, get_logger
from models.security_event import SecurityEvent, SecurityEventValidationError


@dataclass
class BackpressureMetrics:
    """Real-time backpressure and ingestion queue diagnostics."""
    current_queue_size: int = 0
    max_queue_capacity: int = 1000
    peak_queue_size: int = 0
    events_enqueued: int = 0
    events_processed: int = 0
    events_dropped: int = 0
    processing_delay_ms: float = 0.0
    dead_letter_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "current_queue_size": self.current_queue_size,
            "max_queue_capacity": self.max_queue_capacity,
            "peak_queue_size": self.peak_queue_size,
            "events_enqueued": self.events_enqueued,
            "events_processed": self.events_processed,
            "events_dropped": self.events_dropped,
            "processing_delay_ms": round(self.processing_delay_ms, 2),
            "dead_letter_count": self.dead_letter_count,
        }


class DeadLetterStore:
    """Quarantine store for corrupt or malformed events that failed validation."""

    def __init__(self, max_items: int = 500):
        self._store: deque = deque(maxlen=max_items)
        self._lock = threading.Lock()

    def quarantine(self, raw_payload: Any, error: str) -> None:
        with self._lock:
            self._store.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": raw_payload,
                "error": error,
            })

    def get_quarantined_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._store)

    def count(self) -> int:
        with self._lock:
            return len(self._store)


class ResilientEventQueue:
    """
    Bounded thread-safe event queue providing backpressure flow-control,
    exponential retry on locked databases, and quarantine for malformed events.
    """

    def __init__(
        self,
        maxsize: int = 1000,
        logger: Optional[StructuredLogger] = None,
    ):
        self.maxsize = maxsize
        self.logger = logger
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self.dead_letter_store = DeadLetterStore()
        self._metrics = BackpressureMetrics(max_queue_capacity=maxsize)
        self._lock = threading.RLock()

    def enqueue(self, event: Any) -> bool:
        """
        Enqueue an event. If the queue is saturated, records backpressure and drops event
        rather than crashing or causing unbounded memory growth.
        """
        with self._lock:
            self._metrics.events_enqueued += 1
            cur_size = self._queue.qsize()
            if cur_size > self._metrics.peak_queue_size:
                self._metrics.peak_queue_size = cur_size

        try:
            # Non-blocking put to enforce backpressure limit
            self._queue.put_nowait(event)
            with self._lock:
                self._metrics.current_queue_size = self._queue.qsize()
            return True
        except queue.Full:
            with self._lock:
                self._metrics.events_dropped += 1
                self._metrics.current_queue_size = self.maxsize
            if self.logger:
                self.logger.warning(
                    f"Backpressure activated: Ingestion queue full ({self.maxsize}). Event dropped."
                )
            return False

    def process_next(self, handler: Callable[[SecurityEvent], None], timeout: float = 0.5) -> bool:
        """
        Pop and process next event safely. Catches malformed events, validation errors,
        and database lock exceptions without crashing the worker thread.
        """
        try:
            raw_event = self._queue.get(timeout=timeout)
        except queue.Empty:
            return False

        t0 = time.perf_counter()
        try:
            # 1. Validation & Normalization
            if isinstance(raw_event, SecurityEvent):
                valid_event = raw_event
            elif isinstance(raw_event, dict):
                valid_event = SecurityEvent.from_dict(raw_event)
            else:
                raise SecurityEventValidationError(f"Unsupported event payload type: {type(raw_event)}")

            valid_event.validate(strict=False)

            # 2. Execute downstream handler with database retry
            self._execute_with_retry(handler, valid_event)

            with self._lock:
                self._metrics.events_processed += 1
                self._metrics.processing_delay_ms = (time.perf_counter() - t0) * 1000.0
                self._metrics.current_queue_size = self._queue.qsize()
            return True

        except Exception as e:
            # Fail-safe: Quarantine corrupt event, do NOT crash
            self.dead_letter_store.quarantine(raw_event, str(e))
            with self._lock:
                self._metrics.dead_letter_count = self.dead_letter_store.count()
                self._metrics.current_queue_size = self._queue.qsize()
            if self.logger:
                self.logger.error(f"Event failed processing; quarantined to dead-letter store: {e}")
            return False
        finally:
            self._queue.task_done()

    def _execute_with_retry(
        self,
        handler: Callable[[SecurityEvent], None],
        event: SecurityEvent,
        max_retries: int = 3,
    ) -> None:
        """Execute handler with exponential backoff retry on SQLite lock contention."""
        delay = 0.01  # 10ms initial
        for attempt in range(max_retries):
            try:
                handler(event)
                return
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "busy" in str(e).lower():
                    if attempt < max_retries - 1:
                        time.sleep(delay)
                        delay *= 2  # Exponential backoff (10ms -> 20ms -> 40ms)
                        continue
                raise e

    def get_metrics(self) -> BackpressureMetrics:
        """Return current backpressure and flow-control metrics."""
        with self._lock:
            self._metrics.current_queue_size = self._queue.qsize()
            return self._metrics
