"""
Event Normalizer for Secure File Transfer Monitoring System (SFTM).
Converts telemetry from disparate modules into canonical SecurityEvent objects.
"""

from typing import Dict, Any, Optional
from datetime import datetime, timezone
import os

from models.security_event import SecurityEvent


class EventNormalizer:
    """
    Normalizes telemetry from various SFTM components into canonical SecurityEvent instances.
    """

    @classmethod
    def normalize_filesystem_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """
        Normalize a raw filesystem event from FileSystemMonitor.
        
        Maps raw watchdog/filesystem event dicts into canonical SecurityEvent.
        """
        raw_type = str(raw.get("event_type", "")).lower()
        
        # Standardize event_type and action
        action_map = {
            "created": ("file_created", "create"),
            "create": ("file_created", "create"),
            "deleted": ("file_deleted", "delete"),
            "delete": ("file_deleted", "delete"),
            "modified": ("file_modified", "modify"),
            "modify": ("file_modified", "modify"),
            "moved": ("file_moved", "move"),
            "move": ("file_moved", "move"),
        }
        
        event_type, action = action_map.get(raw_type, ("file_event", raw_type or "detect"))
        
        filepath = raw.get("filepath") or raw.get("src_path")
        filename = raw.get("filename")
        if not filename and filepath:
            filename = os.path.basename(filepath)
            
        file_size = raw.get("file_size")
        if file_size is None and filepath and os.path.exists(filepath):
            try:
                file_size = os.path.getsize(filepath)
            except Exception:
                file_size = None

        metadata = dict(raw.get("metadata", {})) if isinstance(raw.get("metadata"), dict) else {}
        if raw.get("dest_path"):
            metadata["dest_path"] = raw.get("dest_path")

        event = SecurityEvent(
            timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            source="filesystem",
            action=action,
            username=raw.get("username"),
            source_ip=raw.get("source_ip"),
            destination_ip=raw.get("destination_ip"),
            protocol=raw.get("protocol", "LOCAL_FS"),
            session_id=raw.get("session_id"),
            filename=filename,
            filepath=filepath,
            file_size=file_size,
            direction=raw.get("direction") or action,
            status=raw.get("status", "detected"),
            result=raw.get("result", "success"),
            process_name=raw.get("process_name"),
            process_pid=raw.get("process_pid"),
            hash_before=raw.get("hash_before"),
            hash_after=raw.get("hash") or raw.get("hash_after"),
            resource=raw.get("resource") or filepath,
            severity=raw.get("severity"),
            metadata=metadata,
        )
        return event

    @classmethod
    def normalize_access_event(cls, raw: Any) -> SecurityEvent:
        """
        Normalize an access control event from AccessLogger.
        Accepts a dict or an AccessEvent object.
        """
        if hasattr(raw, "__dict__") and not isinstance(raw, dict):
            raw_dict = {
                "timestamp": getattr(raw, "timestamp", None),
                "event_type": getattr(raw, "event_type", None),
                "username": getattr(raw, "username", None),
                "source_ip": getattr(raw, "source_ip", None),
                "protocol": getattr(raw, "protocol", "AUTH"),
                "action": getattr(raw, "action", "access"),
                "resource": getattr(raw, "resource", None),
                "result": getattr(raw, "result", None),
                "session_id": getattr(raw, "session_id", None),
                "details": getattr(raw, "details", {}),
            }
        else:
            raw_dict = dict(raw)

        details = raw_dict.get("details", {})
        metadata = dict(details) if isinstance(details, dict) else {"details": details}

        event = SecurityEvent(
            timestamp=raw_dict.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type=f"access_{raw_dict.get('event_type', 'event')}",
            source="access_logger",
            action=raw_dict.get("action", "access"),
            username=raw_dict.get("username"),
            source_ip=raw_dict.get("source_ip"),
            protocol=raw_dict.get("protocol", "AUTH"),
            session_id=raw_dict.get("session_id"),
            resource=raw_dict.get("resource"),
            result=raw_dict.get("result"),
            status="completed" if raw_dict.get("result") == "success" else "flagged",
            severity="medium" if raw_dict.get("result") == "denied" else None,
            metadata=metadata,
        )
        return event

    @classmethod
    def normalize_integrity_event(cls, raw: Any) -> SecurityEvent:
        """
        Normalize an integrity check event from IntegrityChecker.
        Accepts a dict or a HashResult object.
        """
        if hasattr(raw, "__dict__") and not isinstance(raw, dict):
            raw_dict = {
                "timestamp": getattr(raw, "timestamp", None),
                "algorithm": getattr(raw, "algorithm", "sha256"),
                "hash_value": getattr(raw, "hash_value", ""),
                "file_path": getattr(raw, "file_path", None),
                "file_size": getattr(raw, "file_size", None),
                "success": getattr(raw, "success", True),
                "error": getattr(raw, "error", None),
            }
        else:
            raw_dict = dict(raw)

        filepath = raw_dict.get("file_path") or raw_dict.get("filepath")
        filename = raw_dict.get("filename") or (os.path.basename(filepath) if filepath else None)
        
        is_success = raw_dict.get("success", True) and not raw_dict.get("error")
        if "verified" in raw_dict:
            is_success = bool(raw_dict.get("verified"))

        metadata = {
            "algorithm": raw_dict.get("algorithm", "sha256"),
            "expected_hash": raw_dict.get("expected_hash"),
            "actual_hash": raw_dict.get("actual_hash") or raw_dict.get("hash_value") or raw_dict.get("post_hash"),
            "error": raw_dict.get("error"),
        }

        event = SecurityEvent(
            timestamp=raw_dict.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type="integrity_check",
            source="integrity_checker",
            action="verify",
            protocol="LOCAL_FS",
            filename=filename,
            filepath=filepath,
            file_size=raw_dict.get("file_size"),
            hash_after=metadata["actual_hash"],
            hash_before=raw_dict.get("pre_transfer_hash") or metadata.get("expected_hash"),
            resource=filepath,
            result="success" if is_success else "failure",
            status="verified" if is_success else "tampered",
            severity="critical" if not is_success else None,
            metadata=metadata,
        )
        return event

    @classmethod
    def normalize_encryption_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """
        Normalize an encryption audit event from EncryptionAuditor.
        """
        is_valid = bool(raw.get("is_valid", True))
        protocol = raw.get("protocol", "TLS")

        metadata = {
            "cipher_suite": raw.get("cipher_suite"),
            "key_length": raw.get("key_length"),
            "protocol_version": raw.get("protocol_version"),
            "certificate_subject": raw.get("certificate_subject"),
            "certificate_issuer": raw.get("certificate_issuer"),
            "certificate_expiry": raw.get("certificate_expiry"),
            "validation_error": raw.get("validation_error"),
            "host": raw.get("host"),
            "port": raw.get("port"),
        }

        event = SecurityEvent(
            timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type="encryption_audit",
            source="encryption_auditor",
            action="audit",
            source_ip=raw.get("host"),
            protocol=protocol,
            session_id=raw.get("connection_id"),
            result="success" if is_valid else "failure",
            status="valid" if is_valid else "invalid",
            severity="high" if not is_valid else None,
            metadata=metadata,
        )
        return event

    # --- Future-Compatible Placeholder Normalizers for Simulated / Stub Services ---
    # NOTE: SFTP, FTP, and HTTPS listener modules currently operate in simulation/stub mode.
    # The normalizer methods below provide a forward-compatible contract without faking live packet capture.

    @classmethod
    def normalize_transfer_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """
        Normalize a transfer/socket event from SFTP, FTP, or HTTPS.
        """
        proto = str(raw.get("protocol", "SFTP")).upper()
        if proto == "FTP" or proto == "FTPS":
            return cls.normalize_ftp_event(raw)
        elif proto == "HTTPS" or proto == "HTTP":
            return cls.normalize_https_event(raw)
        return cls.normalize_sftp_event(raw)

    @classmethod
    def normalize_sftp_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """Normalize an SFTP event."""
        return SecurityEvent(
            timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type=raw.get("event_type", "file_transfer"),
            source=raw.get("source", "sftp_listener"),
            action=raw.get("action") or raw.get("direction", "transfer"),
            username=raw.get("username"),
            source_ip=raw.get("source_ip"),
            protocol="SFTP",
            session_id=raw.get("session_id"),
            filename=raw.get("filename"),
            filepath=raw.get("filepath"),
            file_size=raw.get("file_size"),
            direction=raw.get("direction"),
            status=raw.get("status", "completed"),
            result=raw.get("result", "success"),
            hash_before=raw.get("hash_before"),
            hash_after=raw.get("hash_after"),
            resource=raw.get("resource") or raw.get("filepath") or raw.get("filename") or f"sftp://{raw.get('source_ip', '127.0.0.1')}",
            severity=raw.get("severity"),
            metadata=dict(raw.get("metadata", {})),
        )

    @classmethod
    def normalize_ftp_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """Normalize an FTP/FTPS event."""
        protocol = raw.get("protocol", "FTP")
        return SecurityEvent(
            timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type=raw.get("event_type", "file_transfer"),
            source=raw.get("source", "ftp_listener"),
            action=raw.get("action") or raw.get("direction", "transfer"),
            username=raw.get("username"),
            source_ip=raw.get("source_ip"),
            protocol=protocol,
            session_id=raw.get("session_id"),
            filename=raw.get("filename"),
            filepath=raw.get("filepath"),
            file_size=raw.get("file_size"),
            direction=raw.get("direction"),
            status=raw.get("status", "completed"),
            result=raw.get("result", "success"),
            hash_before=raw.get("hash_before"),
            hash_after=raw.get("hash_after"),
            resource=raw.get("resource") or raw.get("filepath") or raw.get("filename") or f"ftp://{raw.get('source_ip', '127.0.0.1')}",
            severity=raw.get("severity"),
            metadata={
                "encryption_status": raw.get("encryption_status", "plaintext" if protocol == "FTP" else "encrypted"),
                **dict(raw.get("metadata", {})),
            },
        )

    @classmethod
    def normalize_https_event(cls, raw: Dict[str, Any]) -> SecurityEvent:
        """Normalize an HTTPS event."""
        return SecurityEvent(
            timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            event_type=raw.get("event_type", "file_transfer"),
            source=raw.get("source", "https_listener"),
            action=raw.get("action") or raw.get("direction", "download"),
            username=raw.get("username"),
            source_ip=raw.get("source_ip"),
            destination_ip=raw.get("destination_ip"),
            protocol=raw.get("protocol", "HTTPS"),
            session_id=raw.get("session_id"),
            filename=raw.get("filename"),
            filepath=raw.get("filepath"),
            file_size=raw.get("file_size"),
            direction=raw.get("direction"),
            status=raw.get("status", "completed"),
            result=raw.get("result", "success"),
            hash_before=raw.get("hash_before"),
            hash_after=raw.get("hash_after"),
            resource=raw.get("resource") or raw.get("filepath") or raw.get("filename") or f"https://{raw.get('destination_ip') or raw.get('source_ip', '127.0.0.1')}",
            severity=raw.get("severity"),
            metadata={
                "url": raw.get("url"),
                "content_type": raw.get("content_type"),
                **dict(raw.get("metadata", {})),
            },
        )
