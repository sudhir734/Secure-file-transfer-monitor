"""
Phase 23: Security Hardening, Configuration Integrity, and Artifact Tamper Detection for SFTM.
Protects critical detection rules, configuration files, and evidence logs against unauthorized modification:
- Computes cryptographic SHA-256 baseline hashes of security-critical code and configuration files.
- Continuously verifies file system assets against baseline.
- Generates high-severity SECURITY ALERT when tampering is detected.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from typing import Dict, Any, List, Optional

from logger import StructuredLogger, get_logger
from models.security_event import SecurityEvent


@dataclass
class IntegrityReport:
    """Outcome of configuration and rule artifact integrity verification."""
    is_valid: bool
    verified_files_count: int
    tampered_files: List[str]
    missing_files: List[str]
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "verified_files_count": self.verified_files_count,
            "tampered_files": self.tampered_files,
            "missing_files": self.missing_files,
            "timestamp": self.timestamp,
        }


class ArtifactIntegrityGuard:
    """
    Security Hardening Guard that detects tampering with detection rules,
    system configuration, and critical evidence files.
    """

    def __init__(self, logger: Optional[StructuredLogger] = None):
        self.logger = logger
        self._baselines: Dict[str, str] = {}  # filepath -> expected sha256

    @staticmethod
    def compute_file_sha256(filepath: str) -> Optional[str]:
        """Compute SHA-256 checksum for a given file path."""
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return None
        hasher = hashlib.sha256()
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()

    def register_baseline(self, filepath: str) -> Optional[str]:
        """Record baseline SHA-256 hash for a protected file."""
        digest = self.compute_file_sha256(filepath)
        if digest:
            self._baselines[filepath] = digest
            if self.logger:
                self.logger.debug(f"Registered integrity baseline for {filepath}: {digest[:16]}...")
        return digest

    def register_default_baselines(self, root_dir: str = ".") -> None:
        """Register critical codebase and configuration assets."""
        critical_files = [
            os.path.join(root_dir, "core", "rules_catalog.py"),
            os.path.join(root_dir, "core", "detection_engine.py"),
            os.path.join(root_dir, "config.py"),
        ]
        for cf in critical_files:
            if os.path.exists(cf):
                self.register_baseline(cf)

    def verify_integrity(self) -> IntegrityReport:
        """
        Verify all registered protected files against their SHA-256 baselines.
        Returns IntegrityReport indicating any modified or missing assets.
        """
        tampered = []
        missing = []
        verified = 0

        for filepath, expected_hash in self._baselines.items():
            current_hash = self.compute_file_sha256(filepath)
            if current_hash is None:
                missing.append(filepath)
            elif current_hash != expected_hash:
                tampered.append(filepath)
                if self.logger:
                    self.logger.critical(
                        f"SECURITY ALERT: Tampering detected on protected file '{filepath}'! "
                        f"Expected hash {expected_hash[:16]}... but found {current_hash[:16]}..."
                    )
            else:
                verified += 1

        is_valid = (len(tampered) == 0 and len(missing) == 0)
        return IntegrityReport(
            is_valid=is_valid,
            verified_files_count=verified,
            tampered_files=tampered,
            missing_files=missing,
        )

    def create_tamper_security_event(self, tampered_filepath: str) -> SecurityEvent:
        """Generate a canonical SecurityEvent when configuration tampering is detected."""
        return SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type="security_violation",
            source="integrity_guard",
            action="tamper_detected",
            username="SYSTEM",
            source_ip="127.0.0.1",
            resource=tampered_filepath,
            filename=os.path.basename(tampered_filepath),
            filepath=tampered_filepath,
            status="tampered",
            result="failure",
            severity="critical",
            metadata={
                "alert": "SECURITY ALERT: Detection configuration or rule modified",
                "tampered_asset": tampered_filepath,
            },
        )
