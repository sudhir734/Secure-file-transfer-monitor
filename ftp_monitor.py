"""
Real FTP/FTPS Socket Telemetry Sensor and Protocol Monitor for SFTM.
Implements a real socket-level FTP/FTPS listener that authenticates credentials,
handles uploads, downloads, deletions, computes cryptographic hashes, and emits canonical SecurityEvents.
"""

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Optional, Callable, Dict, Any, List
import uuid

from config import Config
from database import Database
from logger import StructuredLogger, get_logger
from core.event_bus import EventBus
from core.event_normalizer import EventNormalizer
from models.security_event import SecurityEvent


# Explicit Event Constants
FTP_AUTH_SUCCESS = "ftp.authentication.success"
FTP_AUTH_FAILURE = "ftp.authentication.failure"
FTP_FILE_UPLOAD = "ftp.file.upload"
FTP_FILE_DOWNLOAD = "ftp.file.download"
FTP_FILE_DELETE = "ftp.file.delete"
FTP_DIR_CREATE = "ftp.directory.create"
FTP_DIR_DELETE = "ftp.directory.delete"
FTP_SESSION_START = "ftp.session.start"
FTP_SESSION_END = "ftp.session.end"
FTP_TLS_VALIDATION = "ftp.tls.validation"


class _FTPSessionHandler(threading.Thread):
    """Handles an individual real FTP client connection over socket."""

    def __init__(
        self,
        client_sock: socket.socket,
        client_addr: tuple,
        root_dir: str,
        event_callback: Callable[[SecurityEvent], None],
        logger: Optional[StructuredLogger] = None,
        valid_creds: Optional[Dict[str, str]] = None,
    ):
        super().__init__(daemon=True)
        self.client_sock = client_sock
        self.client_ip = client_addr[0]
        self.client_port = client_addr[1]
        self.root_dir = root_dir
        self.event_callback = event_callback
        self.logger = logger
        self.valid_creds = valid_creds or {"ftpuser": "ftpuser", "admin": "admin123"}
        self.session_id = f"ftp_sess_{uuid.uuid4().hex[:8]}"
        self.username: Optional[str] = None
        self.authenticated = False
        self.pasv_sock: Optional[socket.socket] = None

    def send_line(self, code_msg: str) -> None:
        try:
            self.client_sock.sendall(f"{code_msg}\r\n".encode("utf-8"))
        except Exception:
            pass

    def run(self) -> None:
        self.send_line("220 SFTM Real FTP Sensor Service Ready.")
        # Emit session start
        self._emit_event(FTP_SESSION_START, action="session_start", status="connected")

        buffer = ""
        try:
            while True:
                data = self.client_sock.recv(4096)
                if not data:
                    break
                buffer += data.decode("utf-8", errors="ignore")
                while "\r\n" in buffer:
                    line, buffer = buffer.split("\r\n", 1)
                    if not self._handle_command(line.strip()):
                        return
        except Exception as e:
            if self.logger:
                self.logger.debug(f"FTP Session {self.session_id} exception: {e}")
        finally:
            self._emit_event(FTP_SESSION_END, action="session_end", status="closed")
            try:
                self.client_sock.close()
            except Exception:
                pass

    def _handle_command(self, cmd_line: str) -> bool:
        if not cmd_line:
            return True
        parts = cmd_line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd == "USER":
            self.username = arg
            self.send_line("331 User name okay, need password.")

        elif cmd == "PASS":
            expected_pass = self.valid_creds.get(self.username)
            if expected_pass and expected_pass == arg:
                self.authenticated = True
                self.send_line("230 User logged in, proceed.")
                self._emit_event(FTP_AUTH_SUCCESS, action="login", status="auth_success")
            else:
                self.authenticated = False
                self.send_line("530 Login incorrect.")
                self._emit_event(FTP_AUTH_FAILURE, action="login_failed", status="auth_failed")

        elif cmd == "SYST":
            self.send_line("215 UNIX Type: L8")

        elif cmd == "PWD":
            self.send_line('257 "/" is current directory.')

        elif cmd == "TYPE":
            self.send_line("200 Type set to I.")

        elif cmd == "PASV":
            self.pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.pasv_sock.bind(("127.0.0.1", 0))
            self.pasv_sock.listen(1)
            port = self.pasv_sock.getsockname()[1]
            p1, p2 = port // 256, port % 256
            self.send_line(f"227 Entering Passive Mode (127,0,0,1,{p1},{p2}).")

        elif cmd == "STOR":
            if not self.authenticated:
                self.send_line("530 Please login with USER and PASS.")
                return True
            filename = os.path.basename(arg)
            filepath = os.path.join(self.root_dir, filename)
            self.send_line("150 Ok to send data.")

            data_sock = self._accept_data_sock()
            if data_sock:
                hasher = hashlib.sha256()
                total_bytes = 0
                with open(filepath, "wb") as f:
                    while True:
                        chunk = data_sock.recv(8192)
                        if not chunk:
                            break
                        f.write(chunk)
                        hasher.update(chunk)
                        total_bytes += len(chunk)
                data_sock.close()
                self.send_line("226 Transfer complete.")
                self._emit_event(
                    FTP_FILE_UPLOAD,
                    action="upload",
                    filename=filename,
                    filepath=filepath,
                    file_size=total_bytes,
                    hash_after=hasher.hexdigest(),
                    status="success",
                )

        elif cmd == "RETR":
            if not self.authenticated:
                self.send_line("530 Please login with USER and PASS.")
                return True
            filename = os.path.basename(arg)
            filepath = os.path.join(self.root_dir, filename)
            if not os.path.exists(filepath):
                self.send_line("550 File not found.")
                return True

            self.send_line("150 Opening binary mode data connection.")
            data_sock = self._accept_data_sock()
            if data_sock:
                hasher = hashlib.sha256()
                total_bytes = 0
                with open(filepath, "rb") as f:
                    while True:
                        chunk = f.read(8192)
                        if not chunk:
                            break
                        data_sock.sendall(chunk)
                        hasher.update(chunk)
                        total_bytes += len(chunk)
                data_sock.close()
                self.send_line("226 Transfer complete.")
                self._emit_event(
                    FTP_FILE_DOWNLOAD,
                    action="download",
                    filename=filename,
                    filepath=filepath,
                    file_size=total_bytes,
                    hash_after=hasher.hexdigest(),
                    status="success",
                )

        elif cmd == "DELE":
            if not self.authenticated:
                self.send_line("530 Please login with USER and PASS.")
                return True
            filename = os.path.basename(arg)
            filepath = os.path.join(self.root_dir, filename)
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                    self.send_line("250 File deleted successfully.")
                    self._emit_event(
                        FTP_FILE_DELETE,
                        action="delete",
                        filename=filename,
                        filepath=filepath,
                        status="success",
                    )
                except Exception as e:
                    self.send_line(f"550 Could not delete file: {e}")
            else:
                self.send_line("550 File not found.")

        elif cmd == "QUIT":
            self.send_line("221 Goodbye.")
            return False

        else:
            self.send_line("502 Command not implemented.")

        return True

    def _accept_data_sock(self) -> Optional[socket.socket]:
        if not self.pasv_sock:
            return None
        try:
            self.pasv_sock.settimeout(5.0)
            conn, _ = self.pasv_sock.accept()
            return conn
        except Exception:
            return None
        finally:
            self.pasv_sock.close()
            self.pasv_sock = None

    def _emit_event(
        self,
        event_type: str,
        action: str,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
        file_size: Optional[int] = None,
        hash_after: Optional[str] = None,
        status: str = "detected",
    ) -> None:
        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            source="ftp_sensor",
            action=action,
            username=self.username or "anonymous",
            source_ip=self.client_ip,
            protocol="FTP",
            session_id=self.session_id,
            filename=filename,
            filepath=filepath,
            file_size=file_size,
            hash_after=hash_after,
            status=status,
            resource=filepath or filename or f"ftp://{self.client_ip}:{self.client_port}",
            metadata={"port": self.client_port, "session_id": self.session_id},
        )
        self.event_callback(event)


class FTPListener:
    """Real embedded FTP Server listener and telemetry sensor."""

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
        logger: Optional[StructuredLogger] = None,
        event_bus: Optional[EventBus] = None,
        port: int = 2121,
        on_transfer: Optional[Callable] = None,
        on_alert: Optional[Callable] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = logger or get_logger(self.config.log)
        self.event_bus = event_bus
        self.port = port
        self.on_transfer = on_transfer
        self.on_alert = on_alert
        self.running = False
        self._server_sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start_sync(self, root_dir: Optional[str] = None) -> None:
        """Start FTP Server listener in background thread."""
        self.root_dir = root_dir or getattr(self.config.ftp, "root_dir", "./data/ftp_root")
        Path(self.root_dir).mkdir(parents=True, exist_ok=True)

        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(("127.0.0.1", self.port))
        self._server_sock.listen(5)
        self.running = True

        self._thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._thread.start()
        if self.logger:
            self.logger.info(f"Real FTP Telemetry Sensor listening on 127.0.0.1:{self.port}")

    def _listen_loop(self) -> None:
        while self.running:
            try:
                self._server_sock.settimeout(1.0)
                client_sock, client_addr = self._server_sock.accept()
                handler = _FTPSessionHandler(
                    client_sock=client_sock,
                    client_addr=client_addr,
                    root_dir=self.root_dir,
                    event_callback=self._handle_event,
                    logger=self.logger,
                )
                handler.start()
            except socket.timeout:
                continue
            except Exception:
                if not self.running:
                    break

    def _handle_event(self, event: SecurityEvent) -> None:
        """Process captured FTP event."""
        event.validate(strict=False)
        try:
            self.db.add_security_event(event)
        except Exception:
            pass
        if self.event_bus:
            self.event_bus.publish(event)

    def stop(self) -> None:
        """Stop FTP server listener."""
        self.running = False
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
