"""
Structured logging module for Secure File Transfer Monitoring System.
JSON format logging with rotation and multiple handlers.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, Optional

from config import LogConfig


class JSONFormatter(logging.Formatter):
    """Custom JSON formatter for structured logs."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Add exception info if present
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

        # Add extra fields
        if hasattr(record, "extra_fields"):
            log_entry.update(record.extra_fields)

        # Add context data
        if hasattr(record, "context"):
            log_entry["context"] = record.context

        return json.dumps(log_entry)


class StructuredLogger:
    """Wrapper for structured logging with context support."""

    def __init__(self, config: LogConfig):
        self.config = config
        self._setup_logger()

    def _setup_logger(self) -> None:
        """Configure the logger with handlers and formatters."""
        self.logger = logging.getLogger("sftm")
        self.logger.setLevel(getattr(logging, self.config.level))
        self.logger.handlers = []

        # Console handler
        console_handler = logging.StreamHandler()
        log_lvl = getattr(logging, self.config.level.upper(), logging.INFO)
        console_handler.setLevel(log_lvl)
        console_formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)

        # File handler with rotation
        log_path = Path(self.config.path)
        log_path.mkdir(parents=True, exist_ok=True)
        log_file = log_path / "sftm.log"

        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=self.config.max_size_mb * 1024 * 1024,
            backupCount=self.config.backup_count,
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(file_handler)

        # Separate file for errors
        error_file = log_path / "errors.log"
        error_handler = RotatingFileHandler(
            error_file,
            maxBytes=self.config.max_size_mb * 1024 * 1024,
            backupCount=self.config.backup_count,
        )
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(error_handler)

        # Separate file for security telemetry events
        sec_file = log_path / "security_events.log"
        sec_handler = RotatingFileHandler(
            sec_file,
            maxBytes=self.config.max_size_mb * 1024 * 1024,
            backupCount=self.config.backup_count,
        )
        sec_handler.setLevel(logging.INFO)
        sec_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(sec_handler)

        # Separate file for audit integrity trail
        audit_file = log_path / "audit.log"
        audit_handler = RotatingFileHandler(
            audit_file,
            maxBytes=self.config.max_size_mb * 1024 * 1024,
            backupCount=self.config.backup_count,
        )
        audit_handler.setLevel(logging.INFO)
        audit_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(audit_handler)

    def _log(
        self,
        level: int,
        message: str,
        extra: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> None:
        """Internal log method with extra context support."""
        record_extra = {}
        if extra:
            record_extra.update(extra)
        if kwargs:
            record_extra.update(kwargs)

        # Create a new record with extra fields
        record = self.logger.makeRecord(
            self.logger.name,
            level,
            "(unknown file)",
            0,
            message,
            (),
            None,
        )
        record.extra_fields = record_extra
        self.logger.handle(record)

    def debug(self, message: str, **kwargs) -> None:
        self._log(logging.DEBUG, message, **kwargs)

    def info(self, message: str, **kwargs) -> None:
        self._log(logging.INFO, message, **kwargs)

    def warning(self, message: str, **kwargs) -> None:
        self._log(logging.WARNING, message, **kwargs)

    def error(self, message: str, **kwargs) -> None:
        self._log(logging.ERROR, message, **kwargs)

    def critical(self, message: str, **kwargs) -> None:
        self._log(logging.CRITICAL, message, **kwargs)

    def log_transfer(
        self,
        protocol: str,
        filename: str,
        username: str,
        status: str,
        **kwargs,
    ) -> None:
        """Log a file transfer event."""
        self.info(
            f"File transfer: {filename}",
            extra={
                "event_type": "transfer",
                "protocol": protocol,
                "filename": filename,
                "username": username,
                "status": status,
            },
            **kwargs,
        )

    def log_alert(
        self,
        severity: str,
        category: str,
        message: str,
        **kwargs,
    ) -> None:
        """Log a security alert."""
        log_level = {
            "low": logging.INFO,
            "medium": logging.WARNING,
            "high": logging.ERROR,
            "critical": logging.CRITICAL,
        }.get(severity.lower(), logging.WARNING)

        self._log(
            log_level,
            message,
            extra={
                "event_type": "alert",
                "severity": severity,
                "category": category,
            },
            **kwargs,
        )

    def log_access(
        self,
        event_type: str,
        username: str,
        action: str,
        result: str,
        **kwargs,
    ) -> None:
        """Log an access control event."""
        self.info(
            f"Access: {action} by {username}",
            extra={
                "event_type": "access",
                "access_event": event_type,
                "username": username,
                "action": action,
                "result": result,
            },
            **kwargs,
        )

    def log_encryption(
        self,
        protocol: str,
        cipher: str,
        valid: bool,
        **kwargs,
    ) -> None:
        """Log an encryption audit event."""
        level = logging.INFO if valid else logging.WARNING
        self._log(
            level,
            f"Encryption audit: {protocol} - {'valid' if valid else 'INVALID'}",
            extra={
                "event_type": "encryption_audit",
                "protocol": protocol,
                "cipher_suite": cipher,
                "is_valid": valid,
            },
            **kwargs,
        )


def get_logger(config: LogConfig) -> StructuredLogger:
    """Get a configured structured logger."""
    return StructuredLogger(config)
