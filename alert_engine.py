"""
Alert Engine for Secure File Transfer Monitoring System.
Real-time anomaly detection and notification system.
"""

import asyncio
import time
from datetime import datetime, timezone, timedelta
from typing import Optional, Callable, Dict, Any, List, Union
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict

from config import Config, AlertConfig
from database import Database
from logger import StructuredLogger
from threat_intel import ThreatIntel
from models.security_event import SecurityEvent
from core.detection_engine import DetectionEngine


class AlertSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertCategory(Enum):
    TRANSFER_ANOMALY = "transfer_anomaly"
    SECURITY_VIOLATION = "security_violation"
    ENCRYPTION_ISSUE = "encryption_issue"
    INTEGRITY_FAILURE = "integrity_failure"
    ACCESS_VIOLATION = "access_violation"
    SYSTEM_ALERT = "system_alert"


@dataclass
class Alert:
    """Represents a security alert."""
    id: Optional[int]
    timestamp: str
    severity: str
    category: str
    message: str
    source_ip: Optional[str]
    username: Optional[str]
    filename: Optional[str]
    protocol: Optional[str]
    acknowledged: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertRule:
    """Rule for alert detection."""
    name: str
    category: AlertCategory
    condition: Callable[[Dict[str, Any]], bool]
    severity: AlertSeverity
    message_template: str
    enabled: bool = True


class AlertEngine:
    """Real-time alert detection and notification engine."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.alert_config = config.alert
        self.detection_engine = DetectionEngine(config, db, logger, load_default_rules=True)
        self._rules: List[AlertRule] = []
        self._callbacks: List[Callable[[Alert], None]] = []
        self._alert_history: List[Alert] = []
        self._transfer_counts = defaultdict(list)  # user -> [timestamps]
        self._running = False

        self._register_default_rules()

    def _register_default_rules(self) -> None:
        """Register default alert detection rules."""
        self._rules.extend([
            AlertRule(
                name="large_file_transfer",
                category=AlertCategory.TRANSFER_ANOMALY,
                condition=lambda x: (x.get("file_size") or 0) > 100 * 1024 * 1024,  # 100MB
                severity=AlertSeverity.LOW,
                message_template="Large file transfer detected: {filename} ({file_size} bytes)",
            ),
            AlertRule(
                name="failed_authentication",
                category=AlertCategory.SECURITY_VIOLATION,
                condition=lambda x: x.get("status") == "auth_failed",
                severity=AlertSeverity.HIGH,
                message_template="Authentication failed for user: {username}",
            ),
            AlertRule(
                name="encryption_invalid",
                category=AlertCategory.ENCRYPTION_ISSUE,
                condition=lambda x: not x.get("encryption_valid", True),
                severity=AlertSeverity.HIGH,
                message_template="Encryption validation failed: {error}",
            ),
            AlertRule(
                name="integrity_mismatch",
                category=AlertCategory.INTEGRITY_FAILURE,
                condition=lambda x: x.get("hash_match") is False,
                severity=AlertSeverity.CRITICAL,
                message_template="File integrity check failed: {filename}",
            ),
            AlertRule(
                name="unusual_time_access",
                category=AlertCategory.ACCESS_VIOLATION,
                condition=lambda x: self._is_unusual_time(x.get("timestamp")),
                severity=AlertSeverity.MEDIUM,
                message_template="Unusual time access: {username} at {timestamp}",
            ),
            AlertRule(
                name="rapid_transfers",
                category=AlertCategory.TRANSFER_ANOMALY,
                condition=lambda x: self._check_rapid_transfers(x.get("username")),
                severity=AlertSeverity.MEDIUM,
                message_template="Rapid file transfers detected for user: {username}",
            ),
            AlertRule(
                name="permission_denied",
                category=AlertCategory.ACCESS_VIOLATION,
                condition=lambda x: x.get("result") == "denied",
                severity=AlertSeverity.HIGH,
                message_template="Permission denied: {username} tried to access {resource}",
            ),
            AlertRule(
                name="critical_alert",
                category=AlertCategory.SYSTEM_ALERT,
                condition=lambda x: x.get("severity") == "critical",
                severity=AlertSeverity.CRITICAL,
                message_template="Critical alert: {message}",
            ),
            AlertRule(
                name="restricted_path_access",
                category=AlertCategory.SECURITY_VIOLATION,
                condition=lambda x: self._is_restricted_path(x.get("filepath") or x.get("resource")),
                severity=AlertSeverity.CRITICAL,
                message_template="Restricted path accessed: {filename} (User: {username}, Proc: {process_name})",
            ),
            AlertRule(
                name="suspicious_threat_intel",
                category=AlertCategory.SECURITY_VIOLATION,
                condition=lambda x: ThreatIntel.is_suspicious_file(x.get("filename") or "") or ThreatIntel.is_suspicious_process(x.get("process_name") or ""),
                severity=AlertSeverity.HIGH,
                message_template="Threat Intel match: Suspicious file or process '{filename}' accessed by {process_name}",
            ),
        ])

    def _is_unusual_time(self, timestamp: Optional[str]) -> bool:
        """Check if timestamp is during unusual hours (2AM-5AM)."""
        if not timestamp:
            return False
        try:
            dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            hour = dt.hour
            return 2 <= hour <= 5
        except Exception:
            return False

    def _check_rapid_transfers(self, username: Optional[str]) -> bool:
        """Check if user has too many transfers in a short window."""
        if not username:
            return False
        
        now = time.time()
        window = 60  # 1 minute
        threshold = 10  # 10 transfers
        
        # Clean up old timestamps
        self._transfer_counts[username] = [t for t in self._transfer_counts[username] if now - t < window]
        
        # Add current transfer
        self._transfer_counts[username].append(now)
        
        return len(self._transfer_counts[username]) > threshold

    def _is_restricted_path(self, path: Optional[str]) -> bool:
        """Check if path is in restricted paths list."""
        if not path or not isinstance(path, str):
            return False
        
        restricted_paths = getattr(self.config.fs_monitor, "restricted_paths", []) if hasattr(self.config, "fs_monitor") else []
        path_lower = path.lower()
        return any(rp.lower() in path_lower for rp in (restricted_paths or []))

    def add_rule(self, rule: AlertRule) -> None:
        """Add a custom alert rule."""
        self._rules.append(rule)
        self.logger.debug(f"Alert rule added: {rule.name}")

    def remove_rule(self, name: str) -> None:
        """Remove an alert rule by name."""
        self._rules = [r for r in self._rules if r.name != name]
        self.logger.debug(f"Alert rule removed: {name}")

    def register_callback(self, callback: Callable[[Alert], None]) -> None:
        """Register a callback for new alerts."""
        self._callbacks.append(callback)

    def evaluate(self, event_data: Union[Dict[str, Any], SecurityEvent]) -> Optional[Alert]:
        """
        Evaluate event data through the authoritative DetectionEngine and dispatch alerts.
        Eliminates duplicate detection pipelines by treating DetectionEngine as the single source of truth.
        """
        if not hasattr(self, "detection_engine") or not self.detection_engine:
            return None

        try:
            detections = self.detection_engine.evaluate(event_data)
            if detections:
                first_det = detections[0]
                alert = Alert(
                    id=None,
                    timestamp=first_det.timestamp,
                    severity=first_det.severity,
                    category=first_det.category,
                    message=first_det.message,
                    source_ip=first_det.evidence.source_ips[0] if first_det.evidence.source_ips else None,
                    username=first_det.evidence.usernames[0] if first_det.evidence.usernames else None,
                    filename=first_det.evidence.filenames[0] if first_det.evidence.filenames else None,
                    protocol=None,
                    metadata=first_det.metadata,
                )
                self._alert_history.append(alert)
                self._dispatch_callbacks(alert)
                return alert
        except Exception as e:
            self.logger.error(f"Error in DetectionEngine evaluation: {e}")

        return None

    def _dispatch_callbacks(self, alert: Alert) -> None:
        """Dispatch generated alert to registered external callbacks."""
        for callback in self._callbacks:
            try:
                callback(alert)
            except Exception as e:
                self.logger.error(f"Error in alert callback: {e}")

    def handle_security_event(self, event: SecurityEvent) -> Optional[Alert]:
        """
        EventBus subscriber handler for incoming SecurityEvents.
        """
        return self.evaluate(event)

    def _create_alert(self, rule: AlertRule, data: Dict[str, Any]) -> Alert:
        """Create an alert from rule match."""
        # Safe string format with fallback for missing template keys
        safe_data = defaultdict(str, data)
        try:
            message = rule.message_template.format_map(safe_data)
        except Exception:
            message = rule.message_template

        # Calculate risk score
        risk_score = ThreatIntel.get_risk_score(data)
        data["risk_score"] = risk_score

        alert = Alert(
            id=None,
            timestamp=datetime.now(timezone.utc).isoformat(),
            severity=str(rule.severity.value),
            category=str(rule.category.value),
            message=message,
            source_ip=data.get("source_ip"),
            username=data.get("username"),
            filename=data.get("filename"),
            protocol=data.get("protocol"),
            metadata=data,
        )

        return alert

    def _process_alert(self, alert: Alert) -> None:
        """Process a new alert."""
        # Record to database
        alert_data = {
            "timestamp": alert.timestamp,
            "severity": str(alert.severity),
            "category": str(alert.category),
            "message": alert.message,
            "source_ip": alert.source_ip,
            "username": alert.username,
            "filename": alert.filename,
            "protocol": alert.protocol,
        }
        alert_id = self.db.add_alert(alert_data)
        alert.id = alert_id

        # Add to history
        self._alert_history.append(alert)

        # Log
        self.logger.log_alert(
            severity=alert.severity,
            category=alert.category,
            message=alert.message,
            source_ip=alert.source_ip,
            username=alert.username,
        )

        # Notify callbacks
        for callback in self._callbacks:
            try:
                callback(alert)
            except Exception as e:
                self.logger.error(f"Alert callback error: {e}")

        # Send external notification if configured
        self._send_notification(alert)

    def _send_notification(self, alert: Alert) -> None:
        """Send external notification if configured."""
        if alert.severity not in ["high", "critical"]:
            return

        # Email notification
        if self.alert_config.email:
            self._send_email_notification(alert)

        # Webhook notification
        if self.alert_config.webhook_url:
            self._send_webhook_notification(alert)

    def _send_email_notification(self, alert: Alert) -> None:
        """Send email notification (placeholder)."""
        # In production, integrate with SMTP or email service
        self.logger.info(
            f"Email alert would be sent to {self.alert_config.email}",
            subject=f"[{alert.severity.upper()}] {alert.category}",
        )

    def _send_webhook_notification(self, alert: Alert) -> None:
        """Send webhook notification (placeholder)."""
        # In production, POST to webhook URL
        self.logger.info(
            f"Webhook alert would be sent to {self.alert_config.webhook_url}",
            alert_id=alert.id,
        )

    def acknowledge_alert(
        self,
        alert_id: int,
        acknowledged_by: str,
    ) -> bool:
        """Acknowledge an alert."""
        try:
            self.db.acknowledge_alert(alert_id, acknowledged_by)
            for alert in self._alert_history:
                if alert.id == alert_id:
                    alert.acknowledged = True
                    alert.acknowledged_by = acknowledged_by
                    alert.acknowledged_at = datetime.now(timezone.utc).isoformat()
                    break
            self.logger.info(f"Alert {alert_id} acknowledged by {acknowledged_by}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to acknowledge alert: {e}")
            return False

    def get_recent_alerts(
        self,
        hours: int = 24,
        severity: Optional[str] = None,
        limit: int = 100,
    ) -> List[Alert]:
        """Get recent alerts from database."""
        alerts = []

        if severity:
            db_alerts = self.db.get_unacknowledged_alerts(severity)
        else:
            db_alerts = self.db.get_unacknowledged_alerts()

        for row in db_alerts[:limit]:
            alerts.append(Alert(
                id=row["id"],
                timestamp=row["timestamp"],
                severity=row["severity"],
                category=row["category"],
                message=row["message"],
                source_ip=row.get("source_ip"),
                username=row.get("username"),
                filename=row.get("filename"),
                protocol=row.get("protocol"),
                acknowledged=bool(row.get("acknowledged", False)),
            ))

        return alerts

    def get_alert_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get alert summary statistics."""
        db_stats = self.db.get_dashboard_stats()
        alert_stats = db_stats.get("alerts", {})

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "period_hours": hours,
            "by_severity": alert_stats,
            "total_unacknowledged": sum(alert_stats.values()),
            "critical_count": alert_stats.get("critical", 0),
            "high_count": alert_stats.get("high", 0),
        }

    async def start(self) -> None:
        """Start the alert engine."""
        self._running = True
        self.logger.info("Alert engine started")

    async def stop(self) -> None:
        """Stop the alert engine."""
        self._running = False
        self.logger.info("Alert engine stopped")

    def generate_test_alert(self, severity: str) -> Alert:
        """Generate a test alert for verification."""
        test_data = {
            "severity": severity,
            "category": "test",
            "message": f"This is a test alert ({severity})",
            "source_ip": "127.0.0.1",
            "username": "test_user",
        }
        alert = Alert(
            id=None,
            timestamp=datetime.now(timezone.utc).isoformat(),
            severity=severity,
            category="test",
            message=f"Test alert: {severity}",
            source_ip="127.0.0.1",
            username="test_user",
            filename="test.txt",
            protocol="TEST",
            metadata=test_data,
        )
        self._process_alert(alert)
        return alert
