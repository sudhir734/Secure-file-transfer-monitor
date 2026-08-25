"""
FTP Monitor for Secure File Transfer Monitoring System.
Monitors FTP/FTPS connections and file transfers.
"""

import asyncio
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable, Dict, Any

try:
    from ftplib import FTP
except ImportError:
    FTP = None

from config import Config
from database import Database
from logger import StructuredLogger


class FTPListener:
    """FTP/FTPS connection and transfer listener."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
        on_transfer: Optional[Callable] = None,
        on_alert: Optional[Callable] = None,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.on_transfer = on_transfer
        self.on_alert = on_alert
        self.running = False
        self._ftp: Optional[FTP] = None

    async def start(self) -> None:
        """Start the FTP monitor."""
        if not self.config.ftp.enabled:
            self.logger.info("FTP monitor is disabled")
            return

        if not FTP:
            self.logger.error("pyftplib not installed, FTP monitoring disabled")
            return

        self.running = True
        self.logger.info(
            "Starting FTP monitor",
            host=self.config.ftp.host,
            port=self.config.ftp.port,
        )

        try:
            await self._monitor_connections()
        except Exception as e:
            self.logger.error(f"FTP monitor error: {e}")
            self.running = False
            raise

    async def stop(self) -> None:
        """Stop the FTP monitor."""
        self.running = False
        if self._ftp:
            try:
                self._ftp.quit()
            except Exception:
                pass
        self.logger.info("FTP monitor stopped")

    async def _monitor_connections(self) -> None:
        """Monitor FTP connections."""
        self.logger.info("FTP monitor running in simulation mode")

        while self.running:
            await asyncio.sleep(5)

    def log_transfer(
        self,
        filename: str,
        username: str,
        source_ip: str,
        file_size: int,
        direction: str,
        status: str,
        filepath: str,
        session_id: str,
        secure: bool = False,
    ) -> None:
        """Log a detected FTP/FTPS transfer."""
        hash_value = self._calculate_hash(filepath) if Path(filepath).exists() else None

        transfer_data = {
            "protocol": "FTPS" if secure else "FTP",
            "source_ip": source_ip,
            "username": username,
            "filename": filename,
            "filepath": filepath,
            "file_size": file_size,
            "direction": direction,
            "status": status,
            "session_id": session_id,
            "encryption_status": "encrypted" if secure else "plaintext",
            "hash_before": hash_value,
            "hash_after": hash_value,
        }

        self.db.add_transfer(transfer_data)
        self.logger.log_transfer(
            protocol=transfer_data["protocol"],
            filename=filename,
            username=username,
            status=status,
            source_ip=source_ip,
            secure=secure,
        )

        if self.on_transfer:
            self.on_transfer(transfer_data)

    def _calculate_hash(self, filepath: str) -> Optional[str]:
        """Calculate SHA-256 hash of a file."""
        try:
            sha256 = hashlib.sha256()
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            self.logger.error(f"Hash calculation failed: {e}", filepath=filepath)
            return None

    def detect_anomaly(self, anomaly_type: str, details: Dict[str, Any]) -> None:
        """Detect and report an anomaly."""
        severity = "medium"
        if anomaly_type in ["clear_text_password", "anonymous_login"]:
            severity = "high"
        elif anomaly_type in ["large_file", "unusual_time"]:
            severity = "low"
        elif anomaly_type in ["failed_auth", "permission_denied"]:
            severity = "high"
        elif anomaly_type in ["malware_detected", "unauthorized_access"]:
            severity = "critical"

        alert_data = {
            "severity": severity,
            "category": anomaly_type,
            "message": f"FTP anomaly detected: {anomaly_type}",
            "protocol": "FTP/FTPS",
            **details,
        }

        self.db.add_alert(alert_data)
        self.logger.log_alert(
            severity=severity,
            category=anomaly_type,
            message=alert_data["message"],
            **details,
        )

        if self.on_alert:
            self.on_alert(alert_data)

    def check_ftps_available(self) -> bool:
        """Check if FTPS (FTP over SSL/TLS) is available."""
        # In production, would check for explicit or implicit FTPS support
        self.logger.debug("FTPS availability check", host=self.config.ftp.host)
        return True  # Simulation


class FTPSession:
    """Represents an active FTP session."""

    def __init__(self, session_id: str, username: str, source_ip: str, secure: bool = False):
        self.session_id = session_id
        self.username = username
        self.source_ip = source_ip
        self.secure = secure
        self.start_time = datetime.now(timezone.utc)
        self.transfers: list = []
        self.active = True

    def add_transfer(self, transfer: Dict) -> None:
        self.transfers.append(transfer)

    def end(self) -> None:
        self.active = False
        self.end_time = datetime.now(timezone.utc)

    def duration_seconds(self) -> float:
        end = getattr(self, "end_time", datetime.now(timezone.utc))
        return (end - self.start_time).total_seconds()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "username": self.username,
            "source_ip": self.source_ip,
            "protocol": "FTPS" if self.secure else "FTP",
            "start_time": self.start_time.isoformat(),
            "end_time": getattr(self, "end_time", None),
            "transfer_count": len(self.transfers),
            "duration_seconds": self.duration_seconds(),
            "active": self.active,
        }
