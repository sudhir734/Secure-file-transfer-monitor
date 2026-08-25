"""
Canonical Security Event Data Model for Secure File Transfer Monitoring System (SFTM).
Provides a normalized event schema and serialization for all telemetry sources.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import json
from typing import Optional, Dict, Any
import uuid


class SecurityEventValidationError(ValueError):
    """Raised when a SecurityEvent fails validation."""
    pass


@dataclass
class SecurityEvent:
    """
    Canonical normalized security telemetry event.
    
    Represents unified telemetry from filesystem monitors, transfer listeners
    (SFTP, FTP, HTTPS), access logs, integrity checkers, and encryption auditors.
    """
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_type: str = "file_event"
    source: str = "filesystem"
    action: str = "detect"
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: str = "local"
    session_id: Optional[str] = None
    filename: Optional[str] = None
    filepath: Optional[str] = None
    file_size: Optional[int] = None
    direction: Optional[str] = None
    status: str = "detected"
    result: Optional[str] = None
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    hash_before: Optional[str] = None
    hash_after: Optional[str] = None
    resource: Optional[str] = None
    severity: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        """Perform initial sanitization and validation on creation."""
        # Ensure event_id is generated if None or empty
        if not self.event_id:
            self.event_id = str(uuid.uuid4())
        
        # Ensure timestamp is set if None or empty
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()
            
        # Ensure protocol has default
        if not self.protocol:
            self.protocol = "local"
            
        # Ensure status has default
        if not self.status:
            self.status = "detected"
            
        # Ensure metadata is a dict
        if self.metadata is None:
            self.metadata = {}

    def validate(self, strict: bool = True) -> bool:
        """
        Validate the event structure.
        
        Args:
            strict: If True, raises SecurityEventValidationError on failure.
                   If False, returns False.
        """
        errors = []

        if not self.event_id or not isinstance(self.event_id, str):
            errors.append("event_id must be a non-empty string")

        if not self.timestamp or not isinstance(self.timestamp, str):
            errors.append("timestamp must be a non-empty string")

        if not self.event_type or not isinstance(self.event_type, str):
            errors.append("event_type must be a non-empty string")

        if not self.source or not isinstance(self.source, str):
            errors.append("source must be a non-empty string")

        if not self.action or not isinstance(self.action, str):
            errors.append("action must be a non-empty string")

        if not self.protocol or not isinstance(self.protocol, str):
            errors.append("protocol must be a non-empty string")

        if self.file_size is not None:
            if not isinstance(self.file_size, int) or self.file_size < 0:
                errors.append("file_size must be a non-negative integer")

        if self.process_pid is not None:
            if not isinstance(self.process_pid, int) or self.process_pid < 0:
                errors.append("process_pid must be a non-negative integer")

        if errors:
            if strict:
                raise SecurityEventValidationError(f"Invalid SecurityEvent: {', '.join(errors)}")
            return False

        return True

    def to_dict(self) -> Dict[str, Any]:
        """Convert the SecurityEvent to a dictionary representation."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "source": self.source,
            "action": self.action,
            "username": self.username,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "session_id": self.session_id,
            "filename": self.filename,
            "filepath": self.filepath,
            "file_size": self.file_size,
            "direction": self.direction,
            "status": self.status,
            "result": self.result,
            "process_name": self.process_name,
            "process_pid": self.process_pid,
            "hash_before": self.hash_before,
            "hash_after": self.hash_after,
            "resource": self.resource,
            "severity": self.severity,
            "metadata": dict(self.metadata) if self.metadata else {},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], validate: bool = True) -> "SecurityEvent":
        """
        Create a SecurityEvent from a dictionary.
        
        Args:
            data: Dictionary containing event data.
            validate: If True, validates the resulting event.
        """
        if not isinstance(data, dict):
            raise SecurityEventValidationError("Input data must be a dictionary")

        # Copy data and filter known fields
        known_fields = {
            "event_id", "timestamp", "event_type", "source", "action",
            "username", "source_ip", "destination_ip", "protocol",
            "session_id", "filename", "filepath", "file_size", "direction",
            "status", "result", "process_name", "process_pid", "hash_before",
            "hash_after", "resource", "severity", "metadata"
        }
        
        kwargs: Dict[str, Any] = {}
        extra_metadata: Dict[str, Any] = {}
        
        for k, v in data.items():
            if k in known_fields:
                kwargs[k] = v
            else:
                extra_metadata[k] = v

        # Merge extra metadata if any unmapped fields exist
        if extra_metadata:
            current_metadata = kwargs.get("metadata") or {}
            if isinstance(current_metadata, dict):
                merged = dict(current_metadata)
                merged.update(extra_metadata)
                kwargs["metadata"] = merged
            else:
                kwargs["metadata"] = extra_metadata

        event = cls(**kwargs)
        if validate:
            event.validate(strict=True)
        return event

    def to_json(self, indent: Optional[int] = None) -> str:
        """
        Serialize SecurityEvent to a JSON string.
        Safely serializes custom types via str() fallback.
        """
        def _json_default(obj):
            if hasattr(obj, "isoformat"):
                return obj.isoformat()
            return str(obj)

        return json.dumps(self.to_dict(), default=_json_default, indent=indent)

    @classmethod
    def from_json(cls, json_str: str, validate: bool = True) -> "SecurityEvent":
        """
        Deserialize a SecurityEvent from a JSON string.
        
        Args:
            json_str: JSON string.
            validate: If True, validates the resulting event.
        """
        try:
            data = json.loads(json_str)
        except Exception as e:
            raise SecurityEventValidationError(f"Invalid JSON string: {e}") from e
        return cls.from_dict(data, validate=validate)
