"""
Core engine components for SFTM.
"""

from .event_bus import EventBus
from .event_normalizer import EventNormalizer
from .detection_engine import DetectionEngine
from .rules_catalog import get_default_rules
from .mitre_mapper import MitreMatrix, MitreTechnique
from .incident_correlator import IncidentCorrelator

__all__ = [
    "EventBus",
    "EventNormalizer",
    "DetectionEngine",
    "get_default_rules",
    "MitreMatrix",
    "MitreTechnique",
    "IncidentCorrelator",
]
