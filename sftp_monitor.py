"""
SFTP Monitor for Secure File Transfer Monitoring System.
Monitors SFTP/SSH connections and file transfers.
"""

import asyncio
import hashlib
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable, Dict, Any, List

try:
    import paramiko
except ImportError:
    paramiko = None

from config import Config
from database import Database
from logger import StructuredLogger


class SFTPListener:
    """SFTP connection and transfer listener."""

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
        self._socket: Optional[socket.socket] = None

    async def start(self) -> None:
        """Start the SFTP monitor."""
        if not self.config.sftp.enabled:
            self.logger.info("SFTP monitor is disabled")
            return

        if not paramiko:
            self.logger.error("paramiko not installed, SFTP monitoring disabled")
            return

        self.running = True
        self.logger.info(
            "Starting SFTP monitor",
            host=self.config.sftp.host,
            port=self.config.sftp.port,
        )

        try:
            await self._monitor_connections()
        except Exception as e:
            self.logger.error(f"SFTP monitor error: {e}")
            self.running = False
            raise

    async def stop(self) -> None:
        """Stop the SFTP monitor."""
        self.running = False
        if self._socket:
            self._socket.close()
        self.logger.info("SFTP monitor stopped")

    async def _monitor_connections(self) -> None:
        """Monitor SFTP connections."""
        # In production, this would bind to a port and listen for connections
        # For simulation/demo, we'll create mock transfer events
        self.logger.info("SFTP monitor running in simulation mode")

        while self.running:
            await asyncio.sleep(5)
            # Simulate detecting transfers - in real impl, this would parse actual traffic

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
    ) -> None:
        """Log a detected SFTP transfer."""
        # Calculate file hash
        hash_value = self._calculate_hash(filepath) if Path(filepath).exists() else None

        transfer_data = {
            "protocol": "SFTP",
            "source_ip": source_ip,
            "username": username,
            "filename": filename,
            "filepath": filepath,
            "file_size": file_size,
            "direction": direction,
            "status": status,
            "session_id": session_id,
            "hash_before": hash_value,
            "hash_after": hash_value,
        }

        self.db.add_transfer(transfer_data)
        self.logger.log_transfer(
            protocol="SFTP",
            filename=filename,
            username=username,
            status=status,
            source_ip=source_ip,
            file_size=file_size,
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
        if anomaly_type in ["large_file", "unusual_time"]:
            severity = "low"
        elif anomaly_type in ["failed_auth", "permission_denied"]:
            severity = "high"
        elif anomaly_type in ["malware_detected", "unauthorized_access"]:
            severity = "critical"

        alert_data = {
            "severity": severity,
            "category": anomaly_type,
            "message": f"SFTP anomaly detected: {anomaly_type}",
            "protocol": "SFTP",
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


class SFTPSession:
    """Represents an active SFTP session."""

    def __init__(self, session_id: str, username: str, source_ip: str):
        self.session_id = session_id
        self.username = username
        self.source_ip = source_ip
        self.start_time = datetime.now(timezone.utc)
        self.transfers: List[Dict] = []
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
            "start_time": self.start_time.isoformat(),
            "end_time": getattr(self, "end_time", None),
            "transfer_count": len(self.transfers),
            "duration_seconds": self.duration_seconds(),
            "active": self.active,
        }
