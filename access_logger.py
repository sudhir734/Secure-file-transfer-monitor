"""
Access Logger for Secure File Transfer Monitoring System.
Tracks user identities, source IPs, and permissions for all file transfers.
"""

from datetime import datetime, timezone
from typing import Optional, Callable, Dict, Any, List
from dataclasses import dataclass, field
from collections import defaultdict

from config import Config
from database import Database
from logger import StructuredLogger


@dataclass
class AccessEvent:
    """Represents an access control event."""
    timestamp: str
    event_type: str
    username: str
    source_ip: str
    protocol: str
    action: str
    resource: str
    result: str
    session_id: str
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UserSession:
    """Represents an active user session."""
    session_id: str
    username: str
    source_ip: str
    protocol: str
    login_time: str
    last_activity: str
    actions: List[str] = field(default_factory=list)
    resources_accessed: List[str] = field(default_factory=list)
    active: bool = True


class AccessLogger:
    """Logs and tracks access control events."""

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
        self._sessions: Dict[str, UserSession] = {}
        self._user_actions: Dict[str, List[AccessEvent]] = defaultdict(list)

    def log_access(
        self,
        event_type: str,
        username: str,
        action: str,
        resource: str,
        result: str,
        source_ip: str,
        protocol: str,
        session_id: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an access control event and publish canonical SecurityEvent."""
        from core.event_normalizer import EventNormalizer
        event = AccessEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            protocol=protocol,
            action=action,
            resource=resource,
            result=result,
            session_id=session_id,
            details=details or {},
        )

        # 1. Normalize and publish canonical SecurityEvent
        try:
            sec_event = EventNormalizer.normalize_access_event(event)
            sec_event.validate(strict=False)
            self.db.add_security_event(sec_event)
            if self.event_bus:
                self.event_bus.publish(sec_event)
        except Exception as e:
            self.logger.error(f"Error normalizing access SecurityEvent: {e}")

        # 2. Record to database
        self.db.add_access_log({
            "timestamp": event.timestamp,
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "protocol": protocol,
            "action": action,
            "resource": resource,
            "result": result,
            "session_id": session_id,
        })

        # Update session tracking
        self._update_session(session_id, event)

        # Track user actions
        self._user_actions[username].append(event)

        # Log
        self.logger.log_access(
            event_type=event_type,
            username=username,
            action=action,
            result=result,
            source_ip=source_ip,
            protocol=protocol,
        )

        # Check for suspicious activity
        self._check_suspicious_activity(event)

    def _update_session(self, session_id: str, event: AccessEvent) -> None:
        """Update session tracking."""
        if session_id not in self._sessions:
            self._sessions[session_id] = UserSession(
                session_id=session_id,
                username=event.username,
                source_ip=event.source_ip,
                protocol=event.protocol,
                login_time=event.timestamp,
                last_activity=event.timestamp,
            )

        session = self._sessions[session_id]
        session.last_activity = event.timestamp
        session.actions.append(event.action)
        session.resources_accessed.append(event.resource)

    def start_session(
        self,
        session_id: str,
        username: str,
        source_ip: str,
        protocol: str,
    ) -> None:
        """Log a new session start."""
        self.log_access(
            event_type="session_start",
            username=username,
            action="login",
            resource="system",
            result="success",
            source_ip=source_ip,
            protocol=protocol,
            session_id=session_id,
        )

    def end_session(self, session_id: str) -> None:
        """Log a session end."""
        if session_id in self._sessions:
            session = self._sessions[session_id]
            session.active = False

            self.log_access(
                event_type="session_end",
                username=session.username,
                action="logout",
                resource="system",
                result="success",
                source_ip=session.source_ip,
                protocol=session.protocol,
                session_id=session_id,
            )

    def _check_suspicious_activity(self, event: AccessEvent) -> None:
        """Check for suspicious access patterns."""
        suspicious = False
        reason = ""

        # Check for failed access
        if event.result == "denied":
            suspicious = True
            reason = "Access denied"

        # Check for unusual resource access
        if event.resource.startswith("/admin") and event.username != "admin":
            suspicious = True
            reason = "Unauthorized admin access attempt"

        # Check for rapid repeated actions
        user_events = self._user_actions[event.username]
        recent_events = [
            e for e in user_events
            if e.timestamp > event.timestamp
        ]
        if len(recent_events) > 10:
            suspicious = True
            reason = "Rapid repeated actions"

        if suspicious:
            self._raise_alert(event, reason)

    def _raise_alert(self, event: AccessEvent, reason: str) -> None:
        """Raise an alert for suspicious activity."""
        severity = "medium"
        if "admin" in reason.lower():
            severity = "high"
        elif "denied" in reason.lower():
            severity = "medium"

        alert_data = {
            "severity": severity,
            "category": "access_violation",
            "message": f"Access violation: {reason}",
            "protocol": event.protocol,
            "username": event.username,
            "source_ip": event.source_ip,
            "session_id": event.session_id,
        }

        self.db.add_alert(alert_data)
        self.logger.log_alert(
            severity=severity,
            category="access_violation",
            message=alert_data["message"],
            username=event.username,
            source_ip=event.source_ip,
        )

        if self.on_alert:
            self.on_alert(alert_data)

    def get_user_sessions(self, username: str) -> List[Dict[str, Any]]:
        """Get all sessions for a user."""
        sessions = []
        for session_id, session in self._sessions.items():
            if session.username == username:
                sessions.append(session.to_dict())
        return sessions

    def get_active_sessions(self) -> List[Dict[str, Any]]:
        """Get all active sessions."""
        return [
            s.to_dict() for s in self._sessions.values()
            if s.active
        ]

    def get_user_activity_summary(self, username: str) -> Dict[str, Any]:
        """Get activity summary for a user."""
        events = self._user_actions.get(username, [])
        return {
            "username": username,
            "total_events": len(events),
            "sessions": len(set(e.session_id for e in events)),
            "protocols": list(set(e.protocol for e in events)),
            "recent_actions": [e.action for e in events[-10:]],
        }

    def revoke_access(self, username: str, reason: str) -> None:
        """Revoke user access and terminate all sessions."""
        for session_id, session in list(self._sessions.items()):
            if session.username == username and session.active:
                self.end_session(session_id)

        self.logger.log_alert(
            severity="high",
            category="access_revoked",
            message=f"Access revoked for {username}: {reason}",
            username=username,
        )


# Add to_dict method to UserSession
def _session_to_dict(self) -> Dict[str, Any]:
    return {
        "session_id": self.session_id,
        "username": self.username,
        "source_ip": self.source_ip,
        "protocol": self.protocol,
        "login_time": self.login_time,
        "last_activity": self.last_activity,
        "actions": self.actions,
        "resources_accessed": self.resources_accessed,
        "active": self.active,
    }


UserSession.to_dict = _session_to_dict
