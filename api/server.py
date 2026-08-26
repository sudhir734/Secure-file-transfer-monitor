"""
REST Web API Server for SFTM.
Provides HTTP REST endpoints for web dashboards, SIEM connectors, and SOAR automation.
Built with standard library http.server for 100% zero-dependency portability with JSON REST routing.
"""

from datetime import datetime, timezone
import json
import logging
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading
from typing import Optional, Dict, Any
from urllib.parse import urlparse, parse_qs

from config import Config
from database import Database
from purple_team.runner import PurpleRunner


class SftmApiHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for SFTM REST API."""

    db: Optional[Database] = None
    config: Optional[Config] = None

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        """Helper to send JSON response with CORS headers."""
        data = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self) -> None:
        """Handle CORS pre-flight requests."""
        self._send_json(200, {"status": "ok"})

    def do_GET(self) -> None:
        """Route GET endpoints."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path.rstrip("/")
        query_params = parse_qs(parsed_url.query)
        limit = int(query_params.get("limit", [50])[0])

        if path in ["", "/api/v1/health"]:
            self._send_json(200, {
                "status": "healthy",
                "version": "0.2.0",
                "service": "SFTM Cybersecurity Platform",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
        elif path == "/api/v1/stats":
            stats = self.db.get_dashboard_stats() if self.db else {}
            security = self.db.get_security_summary() if self.db else {}
            self._send_json(200, {"stats": stats, "security": security})
        elif path == "/api/v1/incidents":
            incidents = self.db.get_incidents(limit=limit) if self.db else []
            self._send_json(200, {"count": len(incidents), "incidents": incidents})
        elif path.startswith("/api/v1/incidents/"):
            inc_id = path.split("/")[-1]
            incident = self.db.get_incident_by_id(inc_id) if self.db else None
            if incident:
                self._send_json(200, incident)
            else:
                self._send_json(404, {"error": f"Incident '{inc_id}' not found."})
        elif path == "/api/v1/detections":
            detections = self.db.get_recent_detections(limit=limit) if self.db else []
            self._send_json(200, {"count": len(detections), "detections": detections})
        elif path == "/api/v1/mitre":
            summary = self.db.get_mitre_coverage_summary() if self.db else {}
            self._send_json(200, summary)
        elif path == "/api/v1/purple/coverage":
            metrics = self.db.get_detection_coverage_metrics() if self.db else {}
            self._send_json(200, metrics)
        else:
            self._send_json(404, {"error": "Endpoint not found."})

    def do_POST(self) -> None:
        """Route POST endpoints."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path.rstrip("/")

        if path == "/api/v1/purple/run":
            if self.config and self.db:
                runner = PurpleRunner(self.config, self.db)
                report = runner.run_all(verbose=False)
                self._send_json(200, report.to_dict())
            else:
                self._send_json(500, {"error": "Server not fully initialized."})
        else:
            self._send_json(404, {"error": "Endpoint not found."})

    def log_message(self, format, *args):
        """Suppress default HTTP request logging to keep console clean."""
        pass


class SftmApiServer:
    """Server runner for SFTM REST API."""

    def __init__(self, config: Config, db: Database, host: str = "0.0.0.0", port: int = 8080):
        self.config = config
        self.db = db
        self.host = host
        self.port = port
        self.server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, blocking: bool = True) -> None:
        """Start the HTTP REST API server."""
        SftmApiHandler.db = self.db
        SftmApiHandler.config = self.config

        self.server = HTTPServer((self.host, self.port), SftmApiHandler)
        logging.info(f"SFTM REST API Server listening on http://{self.host}:{self.port}")

        if blocking:
            try:
                print(f"[+] SFTM REST API running at http://{self.host}:{self.port}/api/v1/health")
                print("Press Ctrl+C to stop.")
                self.server.serve_forever()
            except KeyboardInterrupt:
                self.stop()
        else:
            self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop the HTTP REST API server."""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            logging.info("SFTM REST API Server stopped.")
