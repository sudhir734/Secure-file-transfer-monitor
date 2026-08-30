"""
File System Monitor for Secure File Transfer Monitoring System.
Monitors directory events (create, move, modify, delete) using watchdog.
"""

import asyncio
import hashlib
import os
import time
import psutil
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Callable, Dict, Any, List

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    Observer = None
    FileSystemEventHandler = object

from config import Config
from database import Database
from logger import StructuredLogger
from models.security_event import SecurityEvent
from core.event_normalizer import EventNormalizer
from core.event_bus import EventBus


class FileSystemMonitor(FileSystemEventHandler):
    """Monitors file system events and logs them."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
        on_event: Optional[Callable] = None,
        on_alert: Optional[Callable] = None,
        event_bus: Optional[EventBus] = None,
        on_security_event: Optional[Callable[[SecurityEvent], None]] = None,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.on_event = on_event
        self.on_alert = on_alert
        self.event_bus = event_bus
        self.on_security_event = on_security_event
        self.observer = None
        self.running = False
        self.watch_path = config.fs_monitor.watch_path if hasattr(config, "fs_monitor") else "."

    def start(self) -> None:
        """Start the file system monitor."""
        if not Observer:
            self.logger.error("watchdog not installed, File System monitoring disabled")
            return

        self.logger.info(f"Starting File System monitor on {self.watch_path}")
        self.observer = Observer()
        self.observer.schedule(self, self.watch_path, recursive=True)
        self.observer.start()
        self.running = True

    def stop(self) -> None:
        """Stop the file system monitor."""
        if self.observer:
            self.observer.stop()
            self.observer.join()
        self.running = False
        self.logger.info("File System monitor stopped")

    def on_created(self, event):
        if not event.is_directory:
            self._process_event(event, "created")

    def on_deleted(self, event):
        if not event.is_directory:
            self._process_event(event, "deleted")

    def on_modified(self, event):
        if not event.is_directory:
            self._process_event(event, "modified")

    def on_moved(self, event):
        if not event.is_directory:
            self._process_event(event, "moved", dest_path=event.dest_path)

    def _process_event(self, event, event_type, dest_path=None):
        """Process a file system event."""
        src_path = event.src_path
        filename = os.path.basename(src_path)

        # Ignore internal log, database, git, and python cache files
        try:
            norm_parts = [p.lower() for p in Path(src_path).parts]
            if any(p in {"logs", ".git", "__pycache__"} for p in norm_parts):
                return
            if norm_parts and norm_parts[-1].endswith((".log", ".db", ".sqlite", ".db-journal", "-journal")):
                return
        except Exception:
            pass

        # Identify user and process
        username = self._get_current_user()
        process_name = self._get_process_for_file(src_path)
        
        # Calculate hash for integrity check
        hash_value = self._calculate_hash(src_path) if os.path.exists(src_path) else None
        
        event_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": "LOCAL_FS",
            "event_type": event_type,
            "filename": filename,
            "filepath": src_path,
            "dest_path": dest_path,
            "username": username,
            "process_name": process_name,
            "hash": hash_value,
            "status": "detected",
        }

        # 1. Canonical SFTM v0.2 SecurityEvent normalization, storage, and publishing
        try:
            security_event = EventNormalizer.normalize_filesystem_event(event_data)
            security_event.validate(strict=False)
            self.db.add_security_event(security_event)

            if self.event_bus:
                self.event_bus.publish(security_event)

            if self.on_security_event:
                self.on_security_event(security_event)
        except Exception as e:
            self.logger.error(f"Error processing canonical SecurityEvent for {src_path}: {e}")

        # 2. Preserve legacy transfer logging for backward compatibility
        transfer_data = {
            "protocol": "LOCAL_FS",
            "filename": filename,
            "filepath": src_path,
            "username": username,
            "process_name": process_name,
            "direction": event_type,
            "status": "completed",
            "hash_after": hash_value,
        }
        self.db.add_transfer(transfer_data)

        self.logger.info(
            f"FS Event: {event_type} - {filename} (User: {username}, Proc: {process_name})",
            path=src_path,
            dest=dest_path
        )

        if self.on_event:
            self.on_event(event_data)

        # Check for sensitive directory/file
        self._check_sensitive(src_path, event_type)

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

    def _check_sensitive(self, filepath: str, event_type: str):
        """Check if the event involves a sensitive file/directory."""
        # Simple policy: any access to 'data' or '.env' is sensitive
        sensitive_keywords = self.config.fs_monitor.ignore_dirs
        is_sensitive = any(kw in filepath.lower() for kw in sensitive_keywords) or ".env" in filepath

        if is_sensitive:
            alert_data = {
                "severity": "high",
                "category": "unauthorized_access",
                "message": f"Sensitive file {event_type}: {filepath}",
                "protocol": "LOCAL_FS",
                "filename": os.path.basename(filepath),
                "username": self._get_current_user(),
                "process_name": self._get_process_for_file(filepath),
            }
            self.db.add_alert(alert_data)
            if self.on_alert:
                self.on_alert(alert_data)

    def _get_current_user(self) -> str:
        """Get the current system user."""
        try:
            return os.getlogin()
        except Exception:
            try:
                import getpass
                return getpass.getuser()
            except Exception:
                return "unknown"

    def _get_process_for_file(self, filepath: str) -> str:
        """Try to identify the process that recently touched the file."""
        try:
            target = os.path.abspath(filepath)
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    if proc.info['pid'] <= 4:
                        continue
                    files = proc.open_files()
                    for f in files:
                        if f.path == target:
                            return proc.info['name']
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:
            pass
        return "unknown"

