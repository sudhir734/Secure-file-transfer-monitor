"""
SFTP Monitor & Telemetry Sensor for Secure File Transfer Monitoring System (SFTM).
Provides real embedded Paramiko SFTP server telemetry and OpenSSH audit log parsing.
Emits canonical SecurityEvents to the EventBus and Database.
"""

import asyncio
import hashlib
import io
import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable, Dict, Any, List, Union

try:
    import paramiko
except ImportError:
    paramiko = None

from config import Config
from database import Database
from logger import StructuredLogger
from models.security_event import SecurityEvent
from core.event_normalizer import EventNormalizer
from core.event_bus import EventBus


# Explicit Event Constants adhering to Phase 14
SFTP_AUTH_SUCCESS = "sftp.authentication.success"
SFTP_AUTH_FAILURE = "sftp.authentication.failure"
SFTP_SESSION_START = "sftp.session.start"
SFTP_SESSION_END = "sftp.session.end"
SFTP_FILE_UPLOAD = "sftp.file.upload"
SFTP_FILE_DOWNLOAD = "sftp.file.download"
SFTP_FILE_MODIFY = "sftp.file.modify"
SFTP_FILE_DELETE = "sftp.file.delete"


class _SFTPServerInterface(paramiko.ServerInterface if paramiko else object):
    """Paramiko SSH Server Interface for SFTP authentication telemetry."""

    def __init__(self, sensor_callback: Callable[[Dict[str, Any]], None], source_ip: str = "127.0.0.1"):
        self.sensor_callback = sensor_callback
        self.source_ip = source_ip
        self.authenticated_user: Optional[str] = None
        self.session_id = f"sftp_{uuid.uuid4().hex[:8]}"

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_none(self, username: str) -> int:
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        valid_creds = {
            "admin": "admin",
            "sftpuser": "sftpuser",
            "test_user": "secret123",
            "analyst": "password",
        }
        
        is_success = username in valid_creds and valid_creds[username] == password
        event_type = SFTP_AUTH_SUCCESS if is_success else SFTP_AUTH_FAILURE
        event_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": "SFTP",
            "event_type": event_type,
            "action": "login" if is_success else "login_failed",
            "username": username,
            "source_ip": self.source_ip,
            "session_id": self.session_id,
            "status": "success" if is_success else "auth_failed",
            "result": "success" if is_success else "failure",
            "severity": "low" if is_success else "high",
            "resource": f"sftp://{self.source_ip}",
            "metadata": {
                "ssh_version": "SSH-2.0-Paramiko",
                "auth_method": "password",
                "session_id": self.session_id,
            }
        }
        self.sensor_callback(event_data)

        if is_success:
            self.authenticated_user = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_subsystem_request(self, channel, name: str) -> bool:
        return name == "sftp"

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
        return True

    def check_channel_shell_request(self, channel) -> bool:
        return True


class _SFTPHandle(paramiko.SFTPHandle if paramiko else object):
    """File handle proxy tracking bytes written/read and computing hashes."""

    def __init__(self, filepath: str, flags: int, username: str, source_ip: str, sensor_callback: Callable):
        super().__init__(flags)
        self.filepath = filepath
        self.filename = os.path.basename(filepath)
        self.username = username
        self.source_ip = source_ip
        self.sensor_callback = sensor_callback
        self.bytes_transferred = 0
        self.hasher = hashlib.sha256()
        
        # Open underlying file
        os_flags = 0
        if flags & os.O_CREAT:
            os_flags |= os.O_CREAT
        if flags & os.O_WRONLY:
            os_flags |= os.O_WRONLY
        elif flags & os.O_RDWR:
            os_flags |= os.O_RDWR
        else:
            os_flags |= os.O_RDONLY
            
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)
        self.f = open(filepath, "wb+" if flags & os.O_CREAT else "rb")

    def stat(self):
        try:
            return paramiko.SFTPAttributes.from_stat(os.fstat(self.f.fileno()))
        except Exception:
            return paramiko.SFTP_OK

    def read(self, offset: int, length: int) -> bytes:
        self.f.seek(offset)
        data = self.f.read(length)
        self.bytes_transferred += len(data)
        self.hasher.update(data)
        return data

    def write(self, offset: int, data: bytes) -> int:
        self.f.seek(offset)
        self.f.write(data)
        self.bytes_transferred += len(data)
        self.hasher.update(data)
        return paramiko.SFTP_OK

    def close(self) -> int:
        self.f.close()
        # Emit file transfer telemetry event
        event_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": "SFTP",
            "event_type": SFTP_FILE_UPLOAD,
            "action": "upload",
            "filename": self.filename,
            "filepath": self.filepath,
            "file_size": self.bytes_transferred,
            "direction": "inbound",
            "status": "success",
            "result": "success",
            "username": self.username,
            "source_ip": self.source_ip,
            "hash_after": self.hasher.hexdigest(),
            "metadata": {
                "ssh_version": "SSH-2.0-Paramiko",
                "auth_method": "password",
                "encryption": "aes128-ctr",
            },
        }
        self.sensor_callback(event_data)
        return paramiko.SFTP_OK


class _SFTPServer(paramiko.SFTPServerInterface if paramiko else object):
    """Paramiko SFTP Subsystem Server Interface."""

    def __init__(self, server_interface: _SFTPServerInterface, root_dir: str = "./data/sftp_root"):
        self.server_interface = server_interface
        self.root_dir = root_dir
        self.username = server_interface.authenticated_user or "unknown"
        self.source_ip = server_interface.source_ip
        self.sensor_callback = server_interface.sensor_callback
        Path(root_dir).mkdir(parents=True, exist_ok=True)

    def _resolve(self, path: str) -> str:
        clean = path.lstrip("/").replace("\\", "/")
        return os.path.join(self.root_dir, clean)

    def open(self, path: str, flags: int, attr):
        full_path = self._resolve(path)
        return _SFTPHandle(full_path, flags, self.username, self.source_ip, self.sensor_callback)

    def list_folder(self, path: str):
        full_path = self._resolve(path)
        try:
            out = []
            for fname in os.listdir(full_path):
                attr = paramiko.SFTPAttributes.from_stat(os.stat(os.path.join(full_path, fname)))
                attr.filename = fname
                out.append(attr)
            return out
        except Exception:
            return paramiko.SFTP_NO_SUCH_FILE

    def stat(self, path: str):
        full_path = self._resolve(path)
        try:
            return paramiko.SFTPAttributes.from_stat(os.stat(full_path))
        except Exception:
            return paramiko.SFTP_NO_SUCH_FILE


class SFTPListener:
    """
    Production-grade SFTP Sensor supporting both live Paramiko SSH/SFTP server
    and external log parsing for OpenSSH /var/log/auth.log.
    """

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: Optional[StructuredLogger] = None,
        event_bus: Optional[EventBus] = None,
        on_transfer: Optional[Callable] = None,
        on_alert: Optional[Callable] = None,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.event_bus = event_bus
        self.on_transfer = on_transfer
        self.on_alert = on_alert
        self.running = False
        self._server_sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._host_key: Optional[paramiko.RSAKey] = None
        self.host = getattr(config.sftp, "host", "127.0.0.1")
        self.port = getattr(config.sftp, "port", 2222)
        self.root_dir = getattr(config.sftp, "root_dir", "./data/sftp_root")

    def _generate_or_load_host_key(self) -> paramiko.RSAKey:
        """Generate an ephemeral in-memory RSA host key."""
        if not self._host_key:
            self._host_key = paramiko.RSAKey.generate(2048)
        return self._host_key

    def _on_sensor_event(self, raw_event: Dict[str, Any]) -> None:
        """Process real sensor event, normalize to SecurityEvent, persist, and publish."""
        try:
            security_event = EventNormalizer.normalize_transfer_event(raw_event)
            security_event.validate(strict=False)
            
            # Persist to database
            self.db.add_security_event(security_event)

            # Publish to EventBus for DetectionEngine
            if self.event_bus:
                self.event_bus.publish(security_event)

            # Backwards-compatibility callbacks
            if raw_event.get("event_type") == "file_transfer" and self.on_transfer:
                self.on_transfer(raw_event)
        except Exception as e:
            if self.logger:
                self.logger.error(f"Error handling SFTP telemetry event: {e}")

    def start_sync(self) -> None:
        """Start the embedded SFTP sensor server in a dedicated daemon thread."""
        if not paramiko:
            if self.logger:
                self.logger.error("paramiko is not installed; SFTP server disabled.")
            return

        self.running = True
        self._generate_or_load_host_key()
        
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(10)
        self._server_sock.settimeout(1.0)

        if self.logger:
            self.logger.info(f"Live SFTP Telemetry Sensor listening on sftp://{self.host}:{self.port}")

        def _listen_loop():
            while self.running:
                try:
                    client_sock, addr = self._server_sock.accept()
                except socket.timeout:
                    continue
                except Exception:
                    break

                client_ip = addr[0]
                transport = paramiko.Transport(client_sock)
                transport.add_server_key(self._host_key)
                transport.set_subsystem_handler(
                    "sftp",
                    paramiko.SFTPServer,
                    sftp_si=_SFTPServer,
                    root_dir=self.root_dir,
                )
                server = _SFTPServerInterface(self._on_sensor_event, source_ip=client_ip)
                
                def _handle_client():
                    try:
                        transport.start_server(server=server)
                        while self.running and transport.is_active():
                            time.sleep(0.05)
                    except Exception:
                        pass
                    finally:
                        try:
                            transport.close()
                        except Exception:
                            pass

                t = threading.Thread(target=_handle_client, daemon=True)
                t.start()

        self._thread = threading.Thread(target=_listen_loop, daemon=True)
        self._thread.start()

    async def start(self) -> None:
        """Async entrypoint for orchestrator."""
        self.start_sync()

    def stop(self) -> None:
        """Stop the SFTP telemetry listener."""
        self.running = False
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
        if self.logger:
            self.logger.info("SFTP Telemetry Sensor stopped.")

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
        """Log manual SFTP transfer."""
        hash_value = self._calculate_hash(filepath) if Path(filepath).exists() else None
        event_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": "SFTP",
            "event_type": "file_transfer",
            "action": "upload" if direction == "inbound" else "download",
            "source_ip": source_ip,
            "username": username,
            "filename": filename,
            "filepath": filepath,
            "file_size": file_size,
            "direction": direction,
            "status": status,
            "result": "success" if status == "success" else "failure",
            "session_id": session_id,
            "hash_before": hash_value,
            "hash_after": hash_value,
        }
        self._on_sensor_event(event_data)

    def _calculate_hash(self, filepath: str) -> Optional[str]:
        """Calculate SHA-256 hash of a file."""
        try:
            sha256 = hashlib.sha256()
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception:
            return None


class SFTPAuditLogWatcher:
    """
    Parser for production OpenSSH audit logs (e.g. /var/log/auth.log or sftp-server logs).
    Translates syslog lines into canonical SecurityEvents.
    """

    def __init__(self, callback: Callable[[SecurityEvent], None]):
        self.callback = callback

    def parse_line(self, line: str) -> Optional[SecurityEvent]:
        """Parse an SSH/SFTP auth log line into a SecurityEvent."""
        if not line:
            return None

        now = datetime.now(timezone.utc).isoformat()
        # Failed password
        if "Failed password for" in line:
            parts = line.split()
            user_idx = parts.index("for") + 1 if "for" in parts else -1
            from_idx = parts.index("from") + 1 if "from" in parts else -1
            username = parts[user_idx] if 0 <= user_idx < len(parts) else "unknown"
            ip = parts[from_idx] if 0 <= from_idx < len(parts) else "unknown"
            
            event = SecurityEvent(
                timestamp=now,
                event_type="auth_failure",
                source="SFTP_AUDIT",
                action="login",
                username=username,
                source_ip=ip,
                protocol="SFTP",
                status="auth_failed",
                result="failure",
                severity="high",
            )
            self.callback(event)
            return event

        # Accepted password/key
        if "Accepted password for" in line or "Accepted publickey for" in line:
            parts = line.split()
            user_idx = parts.index("for") + 1 if "for" in parts else -1
            from_idx = parts.index("from") + 1 if "from" in parts else -1
            username = parts[user_idx] if 0 <= user_idx < len(parts) else "unknown"
            ip = parts[from_idx] if 0 <= from_idx < len(parts) else "unknown"
            
            event = SecurityEvent(
                timestamp=now,
                event_type="auth_success",
                source="SFTP_AUDIT",
                action="login",
                username=username,
                source_ip=ip,
                protocol="SFTP",
                status="success",
                result="success",
                severity="low",
            )
            self.callback(event)
            return event

        return None
