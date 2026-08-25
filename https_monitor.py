"""
HTTPS Monitor for Secure File Transfer Monitoring System.
Monitors HTTPS/TLS-based file transfers.
"""

import asyncio
import hashlib
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable, Dict, Any
from urllib.parse import urlparse

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.poolmanager import PoolManager
except ImportError:
    requests = None
    HTTPAdapter = object
    PoolManager = object

from config import Config
from database import Database
from logger import StructuredLogger


class HTTPSSTLAdapter(HTTPAdapter):  # type: ignore
    """Custom adapter for HTTPS monitoring with SSL context."""

    def __init__(self, monitor_callback: Optional[Callable] = None, **kwargs):
        self.monitor_callback = monitor_callback
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False):
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        self._poolmanager = PoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            ssl_context=ctx,
        )


class HTTPSListener:
    """HTTPS/TLS connection and transfer listener."""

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
        self._session: Optional[requests.Session] = None

    async def start(self) -> None:
        """Start the HTTPS monitor."""
        if not self.config.https.enabled:
            self.logger.info("HTTPS monitor is disabled")
            return

        if not requests:
            self.logger.error("requests not installed, HTTPS monitoring disabled")
            return

        self.running = True
        self.logger.info(
            "Starting HTTPS monitor",
            ports=self.config.https.ports,
        )

        try:
            await self._monitor_connections()
        except Exception as e:
            self.logger.error(f"HTTPS monitor error: {e}")
            self.running = False
            raise

    async def stop(self) -> None:
        """Stop the HTTPS monitor."""
        self.running = False
        if self._session:
            self._session.close()
        self.logger.info("HTTPS monitor stopped")

    async def _monitor_connections(self) -> None:
        """Monitor HTTPS connections."""
        self.logger.info("HTTPS monitor running in simulation mode")

        while self.running:
            await asyncio.sleep(5)

    def log_transfer(
        self,
        url: str,
        filename: str,
        username: str,
        file_size: int,
        direction: str,
        status: str,
        filepath: str,
        session_id: str,
        content_type: str = "application/octet-stream",
    ) -> None:
        """Log a detected HTTPS file transfer."""
        hash_value = self._calculate_hash(filepath) if Path(filepath).exists() else None

        parsed = urlparse(url)
        transfer_data = {
            "protocol": "HTTPS",
            "source_ip": parsed.hostname,
            "destination_ip": None,
            "username": username,
            "filename": filename,
            "filepath": filepath,
            "file_size": file_size,
            "direction": direction,
            "status": status,
            "session_id": session_id,
            "encryption_status": "encrypted",
            "hash_before": hash_value,
            "hash_after": hash_value,
        }

        self.db.add_transfer(transfer_data)
        self.logger.log_transfer(
            protocol="HTTPS",
            filename=filename,
            username=username,
            status=status,
            url=url,
            content_type=content_type,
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
        if anomaly_type in ["self_signed_cert", "expired_cert", "weak_cipher"]:
            severity = "high"
        elif anomaly_type in ["large_file", "unusual_time"]:
            severity = "low"
        elif anomaly_type in ["cert_mismatch", "mixed_content"]:
            severity = "high"
        elif anomaly_type in ["malware_detected", "unauthorized_access"]:
            severity = "critical"

        alert_data = {
            "severity": severity,
            "category": anomaly_type,
            "message": f"HTTPS anomaly detected: {anomaly_type}",
            "protocol": "HTTPS",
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

    def verify_certificate(self, url: str) -> Dict[str, Any]:
        """Verify SSL certificate for a URL."""
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            port = parsed.port or 443

            context = ssl.create_default_context()
            with context.wrap_socket(
                ssl.socket(), server_hostname=hostname
            ) as ssock:
                ssock.settimeout(5)
                ssock.connect((hostname, port))
                cert = ssock.getpeercert()

            return {
                "valid": True,
                "subject": cert.get("subject", {}),
                "issuer": cert.get("issuer", {}),
                "expiry": cert.get("notAfter"),
            }
        except ssl.SSLCertVerificationError as e:
            return {"valid": False, "error": str(e)}
        except Exception as e:
            return {"valid": False, "error": str(e)}


class HTTPSSession:
    """Represents an active HTTPS file transfer session."""

    def __init__(self, session_id: str, username: str, base_url: str):
        self.session_id = session_id
        self.username = username
        self.base_url = base_url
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
            "base_url": self.base_url,
            "start_time": self.start_time.isoformat(),
            "end_time": getattr(self, "end_time", None),
            "transfer_count": len(self.transfers),
            "duration_seconds": self.duration_seconds(),
            "active": self.active,
        }
