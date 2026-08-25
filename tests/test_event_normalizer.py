"""
Unit tests for EventNormalizer across telemetry sources.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.event_normalizer import EventNormalizer
from models.security_event import SecurityEvent
from access_logger import AccessEvent
from integrity_checker import HashResult


class TestEventNormalizer(unittest.TestCase):
    """Test suite for EventNormalizer."""

    def test_normalize_filesystem_event(self):
        """Test normalization of FileSystemMonitor telemetry."""
        raw_fs = {
            "timestamp": "2026-08-22T04:00:00Z",
            "protocol": "LOCAL_FS",
            "event_type": "modified",
            "filename": "confidential.pdf",
            "filepath": "/srv/confidential.pdf",
            "username": "alice",
            "process_name": "notepad.exe",
            "hash": "a1b2c3d4e5f6",
            "status": "detected",
        }
        event = EventNormalizer.normalize_filesystem_event(raw_fs)
        self.assertIsInstance(event, SecurityEvent)
        self.assertEqual(event.event_type, "file_modified")
        self.assertEqual(event.source, "filesystem")
        self.assertEqual(event.action, "modify")
        self.assertEqual(event.filename, "confidential.pdf")
        self.assertEqual(event.filepath, "/srv/confidential.pdf")
        self.assertEqual(event.username, "alice")
        self.assertEqual(event.process_name, "notepad.exe")
        self.assertEqual(event.hash_after, "a1b2c3d4e5f6")
        self.assertTrue(event.validate())

    def test_normalize_access_event_from_dict(self):
        """Test normalization of access event dictionary."""
        raw_access = {
            "timestamp": "2026-08-22T04:00:00Z",
            "event_type": "session_start",
            "username": "bob",
            "source_ip": "10.0.0.12",
            "protocol": "SFTP",
            "action": "login",
            "resource": "system",
            "result": "success",
            "session_id": "sess-99",
            "details": {"key_type": "ed25519"},
        }
        event = EventNormalizer.normalize_access_event(raw_access)
        self.assertIsInstance(event, SecurityEvent)
        self.assertEqual(event.event_type, "access_session_start")
        self.assertEqual(event.source, "access_logger")
        self.assertEqual(event.username, "bob")
        self.assertEqual(event.source_ip, "10.0.0.12")
        self.assertEqual(event.result, "success")
        self.assertEqual(event.metadata.get("key_type"), "ed25519")

    def test_normalize_access_event_from_dataclass(self):
        """Test normalization of AccessEvent dataclass instance."""
        access_obj = AccessEvent(
            timestamp="2026-08-22T04:00:00Z",
            event_type="permission_check",
            username="eve",
            source_ip="192.168.1.100",
            protocol="FTP",
            action="read",
            resource="/admin/keys",
            result="denied",
            session_id="sess-100",
            details={"reason": "insufficient_privileges"},
        )
        event = EventNormalizer.normalize_access_event(access_obj)
        self.assertEqual(event.event_type, "access_permission_check")
        self.assertEqual(event.username, "eve")
        self.assertEqual(event.severity, "medium")
        self.assertEqual(event.metadata["reason"], "insufficient_privileges")

    def test_normalize_integrity_event_from_hash_result(self):
        """Test normalization of HashResult dataclass instance."""
        hash_res = HashResult(
            algorithm="sha256",
            hash_value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            file_path="/etc/hosts",
            file_size=512,
            timestamp="2026-08-22T04:00:00Z",
            success=True,
        )
        event = EventNormalizer.normalize_integrity_event(hash_res)
        self.assertEqual(event.event_type, "integrity_check")
        self.assertEqual(event.source, "integrity_checker")
        self.assertEqual(event.hash_after, hash_res.hash_value)
        self.assertEqual(event.result, "success")

    def test_normalize_encryption_event(self):
        """Test normalization of EncryptionAuditor audit dict."""
        enc_audit = {
            "protocol": "FTPS",
            "connection_id": "conn-001",
            "host": "10.0.0.1",
            "port": 21,
            "is_valid": False,
            "validation_error": "Weak cipher suite detected",
            "cipher_suite": "DES-CBC3-SHA",
            "key_length": 112,
        }
        event = EventNormalizer.normalize_encryption_event(enc_audit)
        self.assertEqual(event.event_type, "encryption_audit")
        self.assertEqual(event.source, "encryption_auditor")
        self.assertEqual(event.result, "failure")
        self.assertEqual(event.severity, "high")
        self.assertEqual(event.metadata["cipher_suite"], "DES-CBC3-SHA")

    def test_normalize_simulation_protocols(self):
        """Test forward-compatible normalizers for SFTP, FTP, and HTTPS."""
        sftp_raw = {
            "filename": "payload.dat",
            "filepath": "/remote/payload.dat",
            "username": "sftp_user",
            "source_ip": "1.2.3.4",
            "direction": "upload",
            "file_size": 4096,
            "session_id": "sftp-sess-1",
        }
        sftp_event = EventNormalizer.normalize_sftp_event(sftp_raw)
        self.assertEqual(sftp_event.protocol, "SFTP")
        self.assertEqual(sftp_event.source, "sftp_listener")
        self.assertEqual(sftp_event.filename, "payload.dat")

        ftp_raw = {
            "filename": "data.csv",
            "filepath": "/ftp/data.csv",
            "username": "ftp_user",
            "source_ip": "5.6.7.8",
            "direction": "download",
            "protocol": "FTPS",
            "session_id": "ftp-sess-1",
        }
        ftp_event = EventNormalizer.normalize_ftp_event(ftp_raw)
        self.assertEqual(ftp_event.protocol, "FTPS")
        self.assertEqual(ftp_event.source, "ftp_listener")

        https_raw = {
            "url": "https://transfer.example.com/file.zip",
            "filename": "file.zip",
            "filepath": "/downloads/file.zip",
            "username": "web_user",
            "direction": "download",
            "file_size": 8192,
            "session_id": "https-sess-1",
        }
        https_event = EventNormalizer.normalize_https_event(https_raw)
        self.assertEqual(https_event.protocol, "HTTPS")
        self.assertEqual(https_event.source, "https_listener")
        self.assertEqual(https_event.metadata["url"], "https://transfer.example.com/file.zip")


if __name__ == "__main__":
    unittest.main()
