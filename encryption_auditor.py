"""
Encryption Auditor for Secure File Transfer Monitoring System.
Verifies TLS/SSL certificate validity and encryption strength.
"""

import ssl
import socket
import re
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple, Callable
from dataclasses import dataclass

from config import Config
from database import Database
from logger import StructuredLogger


@dataclass
class CipherSecurity:
    """Cipher suite security rating."""
    name: str
    key_length: int
    protocol: str
    is_secure: bool
    weakness: Optional[str] = None


# Known weak ciphers
WEAK_CIPHERS = {
    "DES", "RC4", "MD5", "NULL", "EXPORT", "anon", "3DES"
}

# Strong cipher patterns
STRONG_CIPHER_PATTERN = re.compile(
    r"(TLS_AES_256|TLS_CHACHA20|ECDHE-RSA-AES256|ECDHE-ECDSA-AES256)"
)


class EncryptionAuditor:
    """Audits encryption status of file transfer connections."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
        event_bus: Optional[Any] = None,
        on_alert: Optional[Callable] = None,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.event_bus = event_bus
        self.on_alert = on_alert

    def audit_connection(
        self,
        host: str,
        port: int,
        protocol: str,
        connection_id: str,
    ) -> Dict[str, Any]:
        """Audit the encryption of a connection."""
        result = {
            "protocol": protocol,
            "connection_id": connection_id,
            "host": host,
            "port": port,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "is_valid": True,
            "validation_error": None,
        }

        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED

            # Connect and get certificate info
            with socket.create_connection((host, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()

                    # Extract certificate info
                    result["certificate_subject"] = self._extract_subject(cert)
                    result["certificate_issuer"] = self._extract_issuer(cert)
                    result["certificate_expiry"] = self._parse_expiry(cert.get("notAfter"))
                    result["protocol_version"] = ssock.version()
                    result["cipher_suite"] = cipher[0]
                    result["key_length"] = cipher[1]

                    # Validate certificate
                    cert_valid, error = self._validate_certificate(cert)
                    if not cert_valid:
                        result["is_valid"] = False
                        result["validation_error"] = error

                    # Check cipher strength
                    if not self._is_cipher_secure(cipher[0]):
                        result["is_valid"] = False
                        result["validation_error"] = "Weak cipher suite detected"

        except ssl.SSLCertVerificationError as e:
            result["is_valid"] = False
            result["validation_error"] = f"Certificate verification failed: {e}"
        except Exception as e:
            result["is_valid"] = False
            result["validation_error"] = f"Connection error: {e}"

        # Record audit
        self.db.add_encryption_audit(result)

        # Log result
        self.logger.log_encryption(
            protocol=protocol,
            cipher=result.get("cipher_suite", "unknown"),
            valid=result["is_valid"],
            host=host,
            port=port,
        )

        # Alert if invalid
        if not result["is_valid"]:
            self._raise_alert(result)

        return result

    def _extract_subject(self, cert: Any) -> str:
        """Extract certificate subject."""
        subject_attrs = cert.get("subject", [])
        for rdns in subject_attrs:
            for attr, value in rdns:
                if attr == "commonName":
                    return value
        return "Unknown"

    def _extract_issuer(self, cert: Any) -> str:
        """Extract certificate issuer."""
        issuer_attrs = cert.get("issuer", [])
        for rdns in issuer_attrs:
            for attr, value in rdns:
                if attr == "commonName":
                    return value
        return "Unknown"

    def _parse_expiry(self, expiry_str: Optional[str]) -> Optional[str]:
        """Parse certificate expiry date."""
        if not expiry_str:
            return None
        try:
            # Format: 'Mar 15 23:59:59 2026 GMT'
            expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
            return expiry.isoformat()
        except Exception:
            return expiry_str

    def _validate_certificate(self, cert: Any) -> Tuple[bool, Optional[str]]:
        """Validate certificate properties."""
        # Check expiry
        expiry_str = cert.get("notAfter")
        if expiry_str:
            try:
                expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                if expiry < datetime.now():
                    return False, "Certificate expired"
                if expiry < datetime.now() + timedelta(days=7):
                    return False, "Certificate expiring soon"
            except Exception:
                pass

        # Check for self-signed
        subject = self._extract_subject(cert)
        issuer = self._extract_issuer(cert)
        if subject == issuer:
            return False, "Self-signed certificate"

        return True, None

    def _is_cipher_secure(self, cipher: str) -> bool:
        """Check if cipher suite is secure."""
        # Check for weak cipher patterns
        for weak in WEAK_CIPHERS:
            if weak.upper() in cipher.upper():
                return False

        # Check for strong cipher
        if STRONG_CIPHER_PATTERN.search(cipher):
            return True

        # Default: assume secure if not obviously weak
        return True

    def _raise_alert(self, audit_result: Dict[str, Any]) -> None:
        """Raise an alert for invalid encryption."""
        severity = "high"
        error = audit_result.get("validation_error", "")

        if "expired" in error.lower():
            severity = "critical"
        elif "weak" in error.lower():
            severity = "high"
        elif "self-signed" in error.lower():
            severity = "medium"

        alert_data = {
            "severity": severity,
            "category": "encryption_invalid",
            "message": f"Encryption audit failed: {error}",
            "protocol": audit_result["protocol"],
            "host": audit_result.get("host"),
        }

        # Normalize and publish canonical SecurityEvent
        from core.event_normalizer import EventNormalizer
        try:
            sec_event = EventNormalizer.normalize_encryption_event(audit_result)
            sec_event.validate(strict=False)
            self.db.add_security_event(sec_event)
            if self.event_bus:
                self.event_bus.publish(sec_event)
        except Exception as e:
            self.logger.error(f"Error normalizing encryption SecurityEvent: {e}")

        self.db.add_alert(alert_data)
        self.logger.log_alert(
            severity=severity,
            category="encryption_invalid",
            message=alert_data["message"],
            protocol=audit_result["protocol"],
        )

        if self.on_alert:
            self.on_alert(alert_data)

    def get_supported_ciphers(self) -> List[CipherSecurity]:
        """Get list of supported cipher suites with security ratings."""
        # Get default ciphers from SSL context
        context = ssl.create_default_context()
        ciphers = context.get_ciphers()

        results = []
        for cipher in ciphers:
            name = cipher.get("name", "")
            bits = cipher.get("bits", 0)
            protocol = cipher.get("protocol", "TLS")

            is_secure = self._is_cipher_secure(name)
            weakness = None
            if not is_secure:
                for weak in WEAK_CIPHERS:
                    if weak.upper() in name.upper():
                        weakness = f"Contains {weak}"
                        break

            results.append(CipherSecurity(
                name=name,
                key_length=bits,
                protocol=protocol,
                is_secure=is_secure,
                weakness=weakness,
            ))

        return results

    def audit_all_protocols(self) -> Dict[str, Any]:
        """Audit encryption across all configured protocols."""
        results: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocols": {},
            "summary": {
                "total_audited": 0,
                "valid": 0,
                "invalid": 0,
            },
        }

        # Audit SFTP
        if self.config.sftp.enabled:
            result = self.audit_connection(
                self.config.sftp.host,
                self.config.sftp.port,
                "SFTP",
                "sftp-001",
            )
            results["protocols"]["SFTP"] = result
            results["summary"]["total_audited"] += 1
            if result["is_valid"]:
                results["summary"]["valid"] += 1
            else:
                results["summary"]["invalid"] += 1

        # Audit FTPS
        if self.config.ftp.enabled:
            result = self.audit_connection(
                self.config.ftp.host,
                self.config.ftp.port,
                "FTPS",
                "ftp-001",
            )
            results["protocols"]["FTPS"] = result
            results["summary"]["total_audited"] += 1
            if result["is_valid"]:
                results["summary"]["valid"] += 1
            else:
                results["summary"]["invalid"] += 1

        return results
