"""
Cryptographic Tamper-Evident Forensic Audit Logging for SFTM.
Implements canonical JSON event serialization and cryptographic hash chaining:
event_hash = SHA256(previous_hash || canonical_event_data)

Note on Security Limitation:
Hash chaining makes unauthorized modification detectable if the verification model and trust anchor
are protected. It is documented honestly as Tamper-Evident Logging (not an immutable blockchain).
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Optional, Dict, Any, List, Tuple
from models.security_event import SecurityEvent


@dataclass
class ChainVerificationReport:
    """Detailed forensic outcome of an evidence chain integrity verification."""
    is_valid: bool = True
    total_events_verified: int = 0
    verification_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    first_invalid_index: Optional[int] = None
    first_invalid_event_id: Optional[str] = None
    expected_hash: Optional[str] = None
    actual_hash: Optional[str] = None
    error_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "total_events_verified": self.total_events_verified,
            "verification_timestamp": self.verification_timestamp,
            "first_invalid_index": self.first_invalid_index,
            "first_invalid_event_id": self.first_invalid_event_id,
            "expected_hash": self.expected_hash,
            "actual_hash": self.actual_hash,
            "error_reason": self.error_reason,
        }


class ForensicAuditChain:
    """
    Maintains a deterministic cryptographic hash chain for tamper-evident security telemetry.
    """

    GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(self, initial_hash: Optional[str] = None):
        self.current_hash = initial_hash or self.GENESIS_HASH
        self.chain_length = 0

    @staticmethod
    def canonical_serialize(event: SecurityEvent) -> str:
        """
        Produces a stable, deterministic JSON string representation of the SecurityEvent.
        Enforces sorted keys, uniform timestamp representation, and strict encoding.
        """
        canonical_dict = {
            "action": str(event.action or ""),
            "destination_ip": str(event.destination_ip or ""),
            "event_id": str(event.event_id or ""),
            "event_type": str(event.event_type or ""),
            "file_size": int(event.file_size or 0),
            "filename": str(event.filename or ""),
            "filepath": str(event.filepath or ""),
            "hash_after": str(event.hash_after or ""),
            "hash_before": str(event.hash_before or ""),
            "protocol": str(event.protocol or ""),
            "resource": str(event.resource or ""),
            "source": str(event.source or ""),
            "source_ip": str(event.source_ip or ""),
            "timestamp": str(event.timestamp or ""),
            "username": str(event.username or ""),
        }
        return json.dumps(canonical_dict, sort_keys=True, separators=(",", ":"))

    def compute_event_hash(self, previous_hash: str, event: SecurityEvent) -> str:
        """
        Compute event_hash = SHA256(previous_hash || canonical_event_data).
        """
        canonical_payload = self.canonical_serialize(event)
        combined = f"{previous_hash}:{canonical_payload}"
        return hashlib.sha256(combined.encode("utf-8")).hexdigest()

    def append_event(self, event: SecurityEvent) -> str:
        """
        Append an event to the chain, assigning previous_hash and computing event_hash.
        """
        prev = self.current_hash
        event_hash = self.compute_event_hash(prev, event)

        if event.metadata is None:
            event.metadata = {}
        event.metadata["audit_prev_hash"] = prev
        event.metadata["audit_block_hash"] = event_hash

        self.current_hash = event_hash
        self.chain_length += 1
        return event_hash

    seal_event = append_event

    def verify_evidence_chain(self, events: List[SecurityEvent]) -> ChainVerificationReport:
        """
        Verifies the cryptographic continuity and payload integrity of a sequence of SecurityEvents.
        Detects content alteration, row deletion, rogue insertion, or reordering.
        """
        report = ChainVerificationReport(
            is_valid=True,
            total_events_verified=len(events),
            verification_timestamp=datetime.now(timezone.utc).isoformat(),
        )

        expected_prev = self.GENESIS_HASH

        for idx, event in enumerate(events):
            meta = event.metadata or {}
            prev_hash = meta.get("audit_prev_hash")
            stored_hash = meta.get("audit_block_hash")

            # Check 1: Previous hash link
            if prev_hash != expected_prev:
                report.is_valid = False
                report.first_invalid_index = idx
                report.first_invalid_event_id = event.event_id
                report.expected_hash = expected_prev
                report.actual_hash = prev_hash
                report.error_reason = (
                    f"Broken chain link at index {idx} (Event: {event.event_id}): "
                    f"expected prev_hash '{expected_prev}', found '{prev_hash}'"
                )
                return report

            # Check 2: Payload integrity re-computation
            recomputed_hash = self.compute_event_hash(expected_prev, event)
            if stored_hash != recomputed_hash:
                report.is_valid = False
                report.first_invalid_index = idx
                report.first_invalid_event_id = event.event_id
                report.expected_hash = recomputed_hash
                report.actual_hash = stored_hash
                report.error_reason = (
                    f"Tampered event payload at index {idx} (Event: {event.event_id}): "
                    f"recomputed hash '{recomputed_hash}', stored hash '{stored_hash}'"
                )
                return report

            expected_prev = recomputed_hash

        return report

    def export_evidence_dossier(self, incident_id: str, events: List[SecurityEvent]) -> Dict[str, Any]:
        """Generate structured forensic export for an incident investigation dossier."""
        verification = self.verify_evidence_chain(events)
        return {
            "incident_id": incident_id,
            "verification_status": "VALID" if verification.is_valid else "TAMPERED",
            "events_verified_count": len(events),
            "verification_timestamp": verification.verification_timestamp,
            "first_event_hash": events[0].metadata.get("audit_block_hash") if events else None,
            "last_event_hash": events[-1].metadata.get("audit_block_hash") if events else None,
            "verification_details": verification.to_dict(),
        }
