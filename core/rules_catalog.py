"""
Standard Detection Rules Catalog for SFTM.
Contains predefined detection rules mapped to MITRE ATT&CK tactics, techniques, and sliding window thresholds.
"""

from datetime import datetime, timezone
from typing import List, Optional
import os

from models.detection_rule import DetectionRule, AlertSeverity, AlertCategory
from models.security_event import SecurityEvent
from threat_intel import ThreatIntel


def _is_unusual_time(timestamp: Optional[str]) -> bool:
    """Check if ISO timestamp falls between 02:00 and 05:00 UTC."""
    if not timestamp:
        return False
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        return 2 <= dt.hour <= 5
    except Exception:
        return False


def _is_restricted_path(filepath: Optional[str], restricted_list: Optional[List[str]] = None) -> bool:
    """Check if filepath accesses sensitive or restricted files."""
    if not filepath:
        return False
    restricted = restricted_list or [
        "/etc/passwd", "/etc/shadow", "system32/config", ".env", "data/monitor.db", "id_rsa", "credentials"
    ]
    path_lower = filepath.lower().replace("\\", "/")
    return any(r.lower() in path_lower for r in restricted)


def get_default_rules(restricted_paths: Optional[List[str]] = None) -> List[DetectionRule]:
    """Get the standard suite of detection rules."""
    
    # 1. High Volume / Exfiltration Rule
    def cond_exfil(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.action in ["upload", "download", "transfer", "create", "modify", "read"]:
            total_bytes = sum(e.file_size or 0 for e in window) + (event.file_size or 0)
            # Trigger if threshold event count reached or total size > 50MB
            return len(window) + 1 >= 5 or total_bytes > 50 * 1024 * 1024
        return False

    rule_exfil = DetectionRule(
        rule_id="SFTM-EXFIL-001",
        name="High-Volume Data Exfiltration",
        description="High volume of file transfers or large cumulative payload detected in short window.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.EXFILTRATION,
        condition=cond_exfil,
        threshold=5,
        time_window_seconds=60,
        group_by="username",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048.003",
        response_action="ALERT",
        message_template="Exfiltration anomaly detected: {count} events ({bytes} bytes) for user {group_value}",
    )

    # 2. Restricted Path Access Rule
    def cond_restricted(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        target = event.filepath or event.resource
        return _is_restricted_path(target, restricted_paths)

    rule_path = DetectionRule(
        rule_id="SFTM-PATH-001",
        name="Restricted File Access Attempt",
        description="Access or modification of sensitive configuration, credential, or system files.",
        severity=AlertSeverity.CRITICAL,
        category=AlertCategory.DISCOVERY,
        condition=cond_restricted,
        threshold=1,
        time_window_seconds=30,
        group_by="username",
        mitre_tactic="Discovery",
        mitre_technique="T1083",
        response_action="ALERT",
        message_template="Restricted path accessed: {filename} by {group_value} (Process: {process_name})",
    )

    # 3. Cryptographic Integrity Failure Rule
    def cond_integrity(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.event_type in ["file_tampered", "integrity_check", "file_modified"]:
            if event.result == "failure" or event.status == "tampered":
                return True
            if event.hash_before and event.hash_after and event.hash_before != event.hash_after:
                return True
        if event.metadata.get("error") and "mismatch" in str(event.metadata.get("error", "")).lower():
            return True
        return False

    rule_integrity = DetectionRule(
        rule_id="SFTM-INTEG-001",
        name="Cryptographic File Integrity Violation",
        description="File hash verification failed, indicating possible unauthorized tampering.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.INTEGRITY_FAILURE,
        condition=cond_integrity,
        threshold=1,
        time_window_seconds=60,
        group_by="filepath",
        mitre_tactic="Impact",
        mitre_technique="T1565.001",
        response_action="ALERT",
        message_template="File integrity violation on {filename}: expected hash mismatch",
    )

    # 4. Brute Force / Rapid Authentication Failures Rule
    def cond_auth(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.result in ["denied", "failure", "auth_failed"] or event.status in ["auth_failed", "denied"] or event.action == "login_failed":
            return len(window) + 1 >= 5
        return False

    rule_auth = DetectionRule(
        rule_id="SFTM-AUTH-001",
        name="Brute Force Authentication Activity",
        description="Repeated authentication or permission failures detected in rapid succession.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.CREDENTIAL_ACCESS,
        condition=cond_auth,
        threshold=5,
        time_window_seconds=60,
        group_by="source_ip",
        mitre_tactic="Credential Access",
        mitre_technique="T1110.001",
        response_action="ALERT",
        message_template="Repeated authentication failures detected from {group_value} ({count} attempts)",
    )

    # 5. After-Hours File Activity Rule
    def cond_after_hours(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if _is_unusual_time(event.timestamp):
            # Flag if file is sensitive or transfer action is occurring
            return bool(event.filename or event.filepath or event.action in ["upload", "download", "modify"])
        return False

    rule_time = DetectionRule(
        rule_id="SFTM-TIME-001",
        name="After-Hours File Activity",
        description="File movement or modification detected during abnormal hours (02:00 - 05:00 UTC).",
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.DEFENSE_EVASION,
        condition=cond_after_hours,
        threshold=1,
        time_window_seconds=60,
        group_by="username",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1078",
        response_action="ALERT",
        message_template="After-hours activity detected for user {group_value} at {timestamp} on {filename}",
    )

    # 6. Threat Intel Malicious Binary/Script Rule
    def cond_intel(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        filename = event.filename or (os.path.basename(event.filepath) if event.filepath else "")
        proc = event.process_name or ""
        return ThreatIntel.is_suspicious_file(filename) or ThreatIntel.is_suspicious_process(proc)

    rule_intel = DetectionRule(
        rule_id="SFTM-INTEL-001",
        name="Threat Intel Malicious Artifact Access",
        description="Access or transfer involving known suspicious scripts, hacking utilities, or LOLBIN processes.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.SECURITY_VIOLATION,
        condition=cond_intel,
        threshold=1,
        time_window_seconds=60,
        group_by="process_name",
        mitre_tactic="Execution",
        mitre_technique="T1059",
        response_action="ALERT",
        message_template="Threat Intel match: file '{filename}' touched by process '{process_name}' (User: {username})",
    )

    # 7. Insecure Encryption / Cipher Violation Rule
    def cond_encryption(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.event_type in ["encryption_audit", "https.tls.validation.failure", "ftp.tls.validation"]:
            return True
        if event.status in ["insecure_tls", "invalid"]:
            return True
        tls_ver = event.metadata.get("tls_version", "")
        if tls_ver in ["TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"]:
            return True
        return False

    rule_enc = DetectionRule(
        rule_id="SFTM-TLS-001",
        name="Insecure Transport Encryption Violation",
        description="Insecure cipher suite, expired SSL certificate, or deprecated TLS version.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ENCRYPTION_ISSUE,
        condition=cond_encryption,
        threshold=1,
        time_window_seconds=60,
        group_by="source_ip",
        mitre_tactic="Credential Access",
        mitre_technique="T1573",
        response_action="ALERT",
        message_template="Encryption audit violation on {protocol} connection from {group_value}: {error}",
    )

    # 8. Suspicious Archive Creation Staging Rule
    def cond_archive(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        target = (event.filename or event.filepath or "").lower()
        if any(target.endswith(ext) for ext in [".zip", ".tar", ".gz", ".7z", ".rar", ".bz2"]):
            return event.action in ["create", "upload", "modify", "read"]
        return False

    rule_arch = DetectionRule(
        rule_id="SFTM-ARCH-001",
        name="Suspicious Archive File Creation",
        description="Creation or modification of archive container commonly used for staging exfiltration payloads.",
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.COLLECTION,
        condition=cond_archive,
        threshold=1,
        time_window_seconds=60,
        group_by="username",
        mitre_tactic="Collection",
        mitre_technique="T1560.001",
        response_action="ALERT",
        message_template="Suspicious archive staged: {filename} by {group_value}",
    )

    # 9. Data Loss Prevention (DLP) Sensitive Secrets Rule
    def cond_dlp(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.metadata.get("has_sensitive_content") or event.metadata.get("dlp_findings"):
            return True
        return False

    rule_dlp = DetectionRule(
        rule_id="SFTM-DLP-001",
        name="Sensitive Data & Secrets Exposure Violation",
        description="Plaintext exposure of PCI credit cards, PII, AWS API keys, or private cryptographic keys.",
        severity=AlertSeverity.CRITICAL,
        category=AlertCategory.SECURITY_VIOLATION,
        condition=cond_dlp,
        threshold=1,
        time_window_seconds=60,
        group_by="username",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048.003",
        response_action="ALERT",
        message_template="DLP violation: sensitive secrets exposed in {filename} by {group_value}",
    )

    # 10. UEBA Statistical Anomaly Rule
    def cond_ueba(event: SecurityEvent, window: List[SecurityEvent]) -> bool:
        if event.metadata.get("ueba_anomaly") or (event.metadata.get("z_score") and event.metadata.get("z_score") >= 3.0):
            return True
        return False

    rule_ueba = DetectionRule(
        rule_id="SFTM-UEBA-001",
        name="Statistical Volumetric Behavioral Anomaly",
        description="Machine learning statistical baseline deviation exceeding 3 standard deviations (Z-score >= 3.0).",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.TRANSFER_ANOMALY,
        condition=cond_ueba,
        threshold=1,
        time_window_seconds=60,
        group_by="username",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048.003",
        response_action="ALERT",
        message_template="UEBA Anomaly: user {group_value} deviated significantly from baseline (Z-Score: {z_score})",
    )

    rule_integrity_legacy = DetectionRule(
        rule_id="SFTM-INT-001",
        name="Cryptographic File Integrity Violation",
        description="File hash verification failed, indicating possible unauthorized tampering.",
        severity=AlertSeverity.CRITICAL,
        category=AlertCategory.INTEGRITY_FAILURE,
        condition=cond_integrity,
        threshold=1,
        time_window_seconds=60,
        group_by="filepath",
        mitre_tactic="Impact",
        mitre_technique="T1565.001",
        response_action="ALERT",
        message_template="File integrity violation on {filename}: expected hash mismatch",
    )

    rule_enc_legacy = DetectionRule(
        rule_id="SFTM-ENC-001",
        name="Insecure Transport Encryption Violation",
        description="Insecure cipher suite, expired SSL certificate, or deprecated TLS version.",
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ENCRYPTION_ISSUE,
        condition=cond_encryption,
        threshold=1,
        time_window_seconds=60,
        group_by="source_ip",
        mitre_tactic="Credential Access",
        mitre_technique="T1573",
        response_action="ALERT",
        message_template="Encryption audit violation on {protocol} connection from {group_value}: {error}",
    )

    return [
        rule_exfil,
        rule_path,
        rule_integrity,
        rule_integrity_legacy,
        rule_auth,
        rule_time,
        rule_intel,
        rule_enc,
        rule_enc_legacy,
        rule_arch,
        rule_dlp,
        rule_ueba,
    ]
