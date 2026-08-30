"""
Integrity Checker for Secure File Transfer Monitoring System.
Verifies file integrity using SHA-256 hash comparison.
"""

import hashlib
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass

from config import Config
from database import Database
from logger import StructuredLogger


@dataclass
class HashResult:
    """Result of a hash calculation."""
    algorithm: str
    hash_value: str
    file_path: str
    file_size: int
    timestamp: str
    success: bool
    error: Optional[str] = None


class IntegrityChecker:
    """Verifies file integrity using cryptographic hashes."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
        event_bus: Optional[Any] = None,
        on_alert: Optional[callable] = None,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.event_bus = event_bus
        self.on_alert = on_alert
        self._hash_cache: Dict[str, HashResult] = {}

    def calculate_hash(
        self,
        file_path: str,
        algorithm: str = "sha256",
    ) -> HashResult:
        """Calculate cryptographic hash of a file."""
        timestamp = datetime.now(timezone.utc).isoformat()

        try:
            path = Path(file_path)
            if not path.exists():
                return HashResult(
                    algorithm=algorithm,
                    hash_value="",
                    file_path=file_path,
                    file_size=0,
                    timestamp=timestamp,
                    success=False,
                    error="File not found",
                )

            file_size = path.stat().st_size

            if algorithm == "sha256":
                hasher = hashlib.sha256()
            elif algorithm == "md5":
                hasher = hashlib.md5()
            elif algorithm == "sha512":
                hasher = hashlib.sha512()
            else:
                hasher = hashlib.sha256()

            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    hasher.update(chunk)

            hash_value = hasher.hexdigest()

            result = HashResult(
                algorithm=algorithm,
                hash_value=hash_value,
                file_path=file_path,
                file_size=file_size,
                timestamp=timestamp,
                success=True,
            )

            # Cache result
            self._hash_cache[file_path] = result

            return result

        except Exception as e:
            return HashResult(
                algorithm=algorithm,
                hash_value="",
                file_path=file_path,
                file_size=0,
                timestamp=timestamp,
                success=False,
                error=str(e),
            )

    def verify_integrity(
        self,
        file_path: str,
        expected_hash: str,
        algorithm: str = "sha256",
    ) -> Tuple[bool, Optional[str]]:
        """Verify file integrity against expected hash."""
        result = self.calculate_hash(file_path, algorithm)

        if not result.success:
            return False, result.error

        if result.hash_value.lower() == expected_hash.lower():
            self.logger.debug(
                f"Integrity verified: {file_path}",
                hash=expected_hash,
            )
            return True, None
        else:
            error_msg = f"Hash mismatch: expected {expected_hash}, got {result.hash_value}"
            self.logger.warning(
                f"Integrity check failed: {file_path}",
                expected=expected_hash,
                actual=result.hash_value,
            )
            self._raise_alert(file_path, expected_hash, result.hash_value)
            return False, error_msg

    def _raise_alert(
        self,
        file_path: str,
        expected: str,
        actual: str,
    ) -> None:
        """Raise an alert and publish canonical SecurityEvent for integrity failure."""
        from core.event_normalizer import EventNormalizer
        raw_integrity = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "filepath": file_path,
            "filename": os.path.basename(file_path),
            "expected_hash": expected,
            "actual_hash": actual,
            "hash_match": False,
            "details": {
                "file_path": file_path,
                "expected_hash": expected,
                "actual_hash": actual,
            }
        }

        try:
            sec_event = EventNormalizer.normalize_integrity_event(raw_integrity)
            sec_event.validate(strict=False)
            self.db.add_security_event(sec_event)
            if self.event_bus:
                self.event_bus.publish(sec_event)
        except Exception as e:
            self.logger.error(f"Error normalizing integrity SecurityEvent: {e}")

        alert_data = {
            "severity": "critical",
            "category": "integrity_failure",
            "message": f"File integrity check failed: {file_path}",
            "details": {
                "file_path": file_path,
                "expected_hash": expected,
                "actual_hash": actual,
            },
        }

        self.db.add_alert(alert_data)
        self.logger.log_alert(
            severity="critical",
            category="integrity_failure",
            message=alert_data["message"],
            file_path=file_path,
        )

        if self.on_alert:
            self.on_alert(alert_data)

    def verify_transfer_integrity(
        self,
        filename: str,
        filepath: str,
        transfer_id: int,
        pre_transfer_hash: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify integrity of a transferred file."""
        result = {
            "transfer_id": transfer_id,
            "filename": filename,
            "filepath": filepath,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "verified": False,
            "error": None,
        }

        # Calculate post-transfer hash
        post_result = self.calculate_hash(filepath)

        if not post_result.success:
            result["error"] = f"Failed to calculate hash: {post_result.error}"
            return result

        result["post_hash"] = post_result.hash_value
        result["algorithm"] = post_result.algorithm

        # Compare with pre-transfer hash if available
        if pre_transfer_hash:
            if post_result.hash_value.lower() == pre_transfer_hash.lower():
                result["verified"] = True
                self.logger.info(
                    f"Transfer integrity verified: {filename}",
                    transfer_id=transfer_id,
                )
            else:
                result["error"] = "Hash mismatch - file may have been modified"
                self._raise_alert(
                    filepath,
                    pre_transfer_hash,
                    post_result.hash_value,
                )
        else:
            # No pre-hash to compare, just record the post-hash
            result["verified"] = True  # Assume OK if no baseline
            self.logger.info(
                f"Transfer hash recorded: {filename}",
                transfer_id=transfer_id,
                hash=post_result.hash_value,
            )

        # Update transfer record
        self.db.connection()  # Ensure connection exists

        return result

    def get_cached_hash(self, file_path: str) -> Optional[str]:
        """Get cached hash for a file."""
        if file_path in self._hash_cache:
            return self._hash_cache[file_path].hash_value
        return None

    def verify_directory(
        self,
        directory: str,
        baseline_hashes: Dict[str, str],
    ) -> Dict[str, Any]:
        """Verify integrity of all files in a directory."""
        results = {
            "directory": directory,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "files_checked": 0,
            "verified": 0,
            "failed": 0,
            "missing": 0,
            "details": [],
        }

        dir_path = Path(directory)
        if not dir_path.exists():
            results["error"] = "Directory not found"
            return results

        for file_path in dir_path.rglob("*"):
            if file_path.is_file():
                results["files_checked"] += 1
                rel_path = str(file_path.relative_to(dir_path))

                expected = baseline_hashes.get(rel_path)
                if expected:
                    verified, error = self.verify_integrity(
                        str(file_path),
                        expected,
                    )
                    if verified:
                        results["verified"] += 1
                    else:
                        results["failed"] += 1
                        results["details"].append({
                            "file": rel_path,
                            "status": "failed",
                            "error": error,
                        })
                else:
                    results["missing"] += 1
                    results["details"].append({
                        "file": rel_path,
                        "status": "no_baseline",
                    })

        return results

    def create_baseline(self, directory: str) -> Dict[str, str]:
        """Create baseline hashes for all files in a directory."""
        baseline = {}
        dir_path = Path(directory)

        if not dir_path.exists():
            return baseline

        for file_path in dir_path.rglob("*"):
            if file_path.is_file():
                result = self.calculate_hash(str(file_path))
                if result.success:
                    rel_path = str(file_path.relative_to(dir_path))
                    baseline[rel_path] = result.hash_value

        self.logger.info(
            f"Created baseline for {len(baseline)} files",
            directory=directory,
        )

        return baseline
