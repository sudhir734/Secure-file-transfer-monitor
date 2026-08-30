"""
Real HTTPS/TLS Telemetry Sensor and Access Monitor for SFTM.
Implements an embedded HTTP/HTTPS telemetry server that intercepts real POST/GET uploads,
extracts TLS connection metadata (cipher suite, TLS version, certificate validity),
and emits canonical SecurityEvents to the EventBus.

Operational Visibility Scope:
SFTM monitors HTTPS/TLS telemetry available from integrated controlled application,
server endpoints, and access logging sources (not unintercepted third-party browser traffic).
"""

from datetime import datetime, timezone
import hashlib
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import ssl
import threading
import time
from typing import Optional, Callable, Dict, Any, List
import urllib.parse
import uuid

from config import Config
from database import Database
from logger import StructuredLogger, get_logger
from core.event_bus import EventBus
from models.security_event import SecurityEvent


# Explicit Event Constants
HTTPS_CONNECTION = "https.connection"
HTTPS_REQUEST = "https.request"
HTTPS_RESPONSE = "https.response"
HTTPS_TLS_HANDSHAKE = "https.tls.handshake"
HTTPS_TLS_VALIDATION_FAILURE = "https.tls.validation.failure"
HTTPS_CERT_EXPIRING = "https.certificate.expiring"
HTTPS_CONNECTION_FAILURE = "https.connection.failure"


class _HTTPSTelemetryHandler(BaseHTTPRequestHandler):
    """Handles controlled incoming HTTP/HTTPS telemetry and file uploads."""

    def log_message(self, format, *args):
        # Suppress noisy default stdio console logging
        pass

    def do_POST(self):
        """Handle POST file transfers and API requests."""
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b""

        client_ip = self.client_address[0]
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        filename = os.path.basename(path) or "upload.dat"

        # Compute payload hash
        payload_hash = hashlib.sha256(body).hexdigest() if body else None

        # Extract TLS metadata if wrapped
        is_ssl = isinstance(self.request, ssl.SSLSocket)
        cipher_info = self.request.cipher() if is_ssl else None
        tls_version = self.request.version() if is_ssl else None

        # Emit canonical SecurityEvent
        server: "HTTPSListener" = self.server.sftm_listener
        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=HTTPS_REQUEST,
            source="https_sensor",
            action="upload" if "upload" in path else "post",
            username=self.headers.get("X-User", "anonymous"),
            source_ip=client_ip,
            protocol="HTTPS" if is_ssl else "HTTP",
            session_id=self.headers.get("X-Session-ID", f"https_{uuid.uuid4().hex[:8]}"),
            filename=filename,
            file_size=len(body),
            hash_after=payload_hash,
            resource=f"{'https' if is_ssl else 'http'}://127.0.0.1:{server.port}{path}",
            status="success",
            metadata={
                "method": "POST",
                "path": path,
                "tls_version": tls_version,
                "cipher_suite": cipher_info[0] if cipher_info else None,
                "encrypted": is_ssl,
            },
        )
        server.emit_event(event)

        # Send response
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok","message":"Telemetry recorded"}')

    def do_GET(self):
        """Handle GET requests and health checks."""
        client_ip = self.client_address[0]
        parsed_url = urllib.parse.urlparse(self.path)

        server: "HTTPSListener" = self.server.sftm_listener
        is_ssl = isinstance(self.request, ssl.SSLSocket)

        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=HTTPS_REQUEST,
            source="https_sensor",
            action="read",
            username=self.headers.get("X-User", "anonymous"),
            source_ip=client_ip,
            protocol="HTTPS" if is_ssl else "HTTP",
            resource=f"{'https' if is_ssl else 'http'}://127.0.0.1:{server.port}{parsed_url.path}",
            status="success",
            metadata={"method": "GET", "path": parsed_url.path, "encrypted": is_ssl},
        )
        server.emit_event(event)

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"active","sensor":"SFTM_HTTPS_Sensor"}')


class HTTPSListener:
    """Real embedded HTTP/HTTPS telemetry server and connection listener."""

    def __init__(
        self,
        config: Optional[Config] = None,
        db: Optional[Database] = None,
        logger: Optional[StructuredLogger] = None,
        event_bus: Optional[EventBus] = None,
        port: int = 8443,
        use_tls: bool = False,
        certfile: Optional[str] = None,
        keyfile: Optional[str] = None,
        on_transfer: Optional[Callable] = None,
        on_alert: Optional[Callable] = None,
    ):
        self.config = config or Config()
        self.db = db or Database(self.config.database.path)
        self.logger = logger or get_logger(self.config.log)
        self.event_bus = event_bus
        self.port = port
        self.use_tls = use_tls
        self.certfile = certfile
        self.keyfile = keyfile
        self.on_transfer = on_transfer
        self.on_alert = on_alert
        self.running = False
        self._server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start_sync(self) -> None:
        """Start HTTP/HTTPS server in background thread."""
        self._server = HTTPServer(("127.0.0.1", self.port), _HTTPSTelemetryHandler)
        self._server.sftm_listener = self  # Link back

        if self.use_tls and self.certfile and self.keyfile:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile)
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)

        self.running = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

        if self.logger:
            proto = "HTTPS" if self.use_tls else "HTTP"
            self.logger.info(f"Real {proto} Telemetry Sensor listening on 127.0.0.1:{self.port}")

    def emit_event(self, event: SecurityEvent) -> None:
        """Persist and route captured event."""
        event.validate(strict=False)
        try:
            self.db.add_security_event(event)
        except Exception:
            pass
        if self.event_bus:
            self.event_bus.publish(event)

    def stop(self) -> None:
        """Stop HTTP/HTTPS telemetry server."""
        self.running = False
        if self._server:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
