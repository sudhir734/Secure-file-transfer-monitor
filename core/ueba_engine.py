"""
User & Entity Behavior Analytics (UEBA) Engine for SFTM.
Builds dynamic statistical baseline profiles per user/entity and computes Z-score anomaly metrics.
"""

from collections import defaultdict
import math
import threading
import time
from typing import Dict, Any, List, Optional, Tuple

from models.security_event import SecurityEvent


class UebaProfile:
    """Statistical profile representing historical behavior baseline for a specific entity."""

    def __init__(self, entity_key: str, max_history: int = 100):
        self.entity_key = entity_key
        self.max_history = max_history
        self.transfer_sizes: List[int] = []
        self.transfer_timestamps: List[float] = []
        self.hourly_frequency: Dict[int, int] = defaultdict(int)

    def record_event(self, size_bytes: Optional[int] = None, timestamp_epoch: Optional[float] = None) -> None:
        """Record an observed event into the entity profile."""
        ts = timestamp_epoch if timestamp_epoch is not None else time.time()
        self.transfer_timestamps.append(ts)
        if len(self.transfer_timestamps) > self.max_history:
            self.transfer_timestamps.pop(0)

        # Record hour (0-23)
        hour = time.gmtime(ts).tm_hour
        self.hourly_frequency[hour] += 1

        if size_bytes is not None and size_bytes > 0:
            self.transfer_sizes.append(size_bytes)
            if len(self.transfer_sizes) > self.max_history:
                self.transfer_sizes.pop(0)

    @property
    def mean_size(self) -> float:
        if not self.transfer_sizes:
            return 0.0
        return sum(self.transfer_sizes) / len(self.transfer_sizes)

    @property
    def std_dev_size(self) -> float:
        if len(self.transfer_sizes) < 2:
            return 0.0
        mean = self.mean_size
        variance = sum((x - mean) ** 2 for x in self.transfer_sizes) / (len(self.transfer_sizes) - 1)
        return math.sqrt(variance)

    def calculate_z_score(self, current_size: int) -> float:
        """Calculate statistical Z-Score for a file transfer size."""
        if len(self.transfer_sizes) < 5 or self.std_dev_size == 0.0:
            return 0.0
        return (current_size - self.mean_size) / self.std_dev_size

    def is_unusual_hour(self, hour: int) -> bool:
        """Check if access hour is rare (< 5% of historical access)."""
        total_accesses = sum(self.hourly_frequency.values())
        if total_accesses < 10:
            return False
        freq = self.hourly_frequency.get(hour, 0)
        return (freq / total_accesses) < 0.05


class UebaEngine:
    """
    UEBA Engine managing dynamic behavioral profiles and calculating statistical anomalies.
    """

    def __init__(self, z_score_threshold: float = 3.0):
        self.z_score_threshold = z_score_threshold
        self._profiles: Dict[str, UebaProfile] = {}
        self._lock = threading.RLock()

    def get_or_create_profile(self, entity_key: str) -> UebaProfile:
        with self._lock:
            if entity_key not in self._profiles:
                self._profiles[entity_key] = UebaProfile(entity_key)
            return self._profiles[entity_key]

    def evaluate_event(self, event: SecurityEvent) -> Dict[str, Any]:
        """
        Evaluate a SecurityEvent against the entity's dynamic statistical profile.
        Returns anomaly diagnosis including Z-score, baseline mean, and deviation magnitude.
        """
        entity_key = event.username or event.source_ip or "unknown_entity"
        profile = self.get_or_create_profile(entity_key)

        file_size = event.file_size or 0
        z_score = profile.calculate_z_score(file_size) if file_size > 0 else 0.0
        is_volumetric_anomaly = z_score >= self.z_score_threshold

        # Evaluate timing
        try:
            from datetime import datetime
            dt = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
            hour = dt.hour
        except Exception:
            hour = time.gmtime().tm_hour

        is_timing_anomaly = profile.is_unusual_hour(hour)

        # Update profile with current observation
        profile.record_event(size_bytes=file_size, timestamp_epoch=time.time())

        return {
            "entity_key": entity_key,
            "is_anomaly": is_volumetric_anomaly or is_timing_anomaly,
            "is_volumetric_anomaly": is_volumetric_anomaly,
            "is_timing_anomaly": is_timing_anomaly,
            "z_score": round(z_score, 2),
            "baseline_mean_bytes": round(profile.mean_size, 2),
            "baseline_std_dev": round(profile.std_dev_size, 2),
            "sample_count": len(profile.transfer_sizes),
        }
