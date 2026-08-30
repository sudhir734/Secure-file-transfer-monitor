"""
Cryptographic Forensic Audit Hash Chaining for SFTM.
Provides tamper-evident event verification where each event incorporates
the cryptographic SHA-256 digest of the preceding event:
H_n = SHA-256(H_{n-1} || EventID_n || Timestamp_n || PayloadHash_n)
"""

import hashlib
import json
from typing import Optional, Dict, Any, List, Tuple
from models.security_event import SecurityEvent


class ForensicAuditChain:
    """
    Maintains a cryptographic blockchain-like tamper-evident hash chain
    for high-integrity security audit logging.
    """

    GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(self, last_hash: Optional[str] = None):
        self.current_hash = last_hash or self.GENESIS_HASH
        self.chain_length = 0

    def compute_event_digest(self, event: SecurityEvent) -> str:
        """Compute the cryptographic payload digest of a single SecurityEvent."""
        payload = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "source": event.source,
            "action": event.action,
            "username": event.username,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "protocol": event.protocol,
            "filename": event.filename,
            "file_size": event.file_size,
            "hash_after": event.hash_after,
        }
        serialized = json.dumps(payload, sort_keys=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def append_event(self, event: SecurityEvent) -> str:
        """
        Append an event to the audit chain, returning its new chained cryptographic hash.
        """
        event_digest = self.compute_event_digest(event)
        combined = f"{self.current_hash}:{event.event_id}:{event.timestamp}:{event_digest}"
        block_hash = hashlib.sha256(combined.encode("utf-8")).hexdigest()
        
        # Store in event metadata
        if not event.metadata:
            event.metadata = {}
        event.metadata["audit_prev_hash"] = self.current_hash
        event.metadata["audit_block_hash"] = block_hash

        self.current_hash = block_hash
        self.chain_length += 1
        return block_hash

    def verify_chain(self, events: List[SecurityEvent]) -> Tuple[bool, Optional[str]]:
        """
        Verify the mathematical integrity of a sequence of chained SecurityEvents.
        Returns (is_valid, error_description).
        """
        expected_prev = self.GENESIS_HASH
        for idx, event in enumerate(events):
            prev_hash = event.metadata.get("audit_prev_hash") if event.metadata else None
            block_hash = event.metadata.get("audit_block_hash") if event.metadata else None

            if prev_hash != expected_prev:
                return False, f"Broken chain link at index {idx} (Event: {event.event_id}): expected prev {expected_prev}, found {prev_hash}"

            event_digest = self.compute_event_digest(event)
            combined = f"{prev_hash}:{event.event_id}:{event.timestamp}:{event_digest}"
            recomputed_block = hashlib.sha256(combined.encode("utf-8")).hexdigest()

            if block_hash != recomputed_block:
                return False, f"Tampered event payload at index {idx} (Event: {event.event_id}): recomputed {recomputed_block}, found {block_hash}"

            expected_prev = block_hash

        return True, None
