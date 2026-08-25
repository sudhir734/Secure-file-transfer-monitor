"""
Automated Response and Active Defense Data Models for SFTM.
Provides structured schemas for automated containment actions, policy definitions,
quarantine records, IP blocks, and forensic remediation auditing.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Optional, Dict, Any, List
import uuid


class ResponseActionType(Enum):
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"
    QUARANTINE_FILE = "quarantine_file"
    RESTORE_FILE = "restore_file"
    TERMINATE_SESSION = "terminate_session"
    REVOKE_USER = "revoke_user"
    WEBHOOK_ALERT = "webhook_alert"


class ResponseStatus(Enum):
    PENDING = "pending"
    EXECUTED = "executed"
    REVERTED = "reverted"
    FAILED = "failed"
    APPROVAL_REQUIRED = "approval_required"


@dataclass
class ResponsePolicy:
    """Configurable automated response policy."""
    policy_id: str
    name: str
    description: str
    condition_severity: List[str] = field(default_factory=lambda: ["critical"])
    condition_rules: List[str] = field(default_factory=list)
    condition_tactics: List[str] = field(default_factory=list)
    action_type: str = "block_ip"
    auto_execute: bool = True
    cooldown_seconds: int = 300
    parameters: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "name": self.name,
            "description": self.description,
            "condition_severity": list(self.condition_severity),
            "condition_rules": list(self.condition_rules),
            "condition_tactics": list(self.condition_tactics),
            "action_type": self.action_type,
            "auto_execute": self.auto_execute,
            "cooldown_seconds": self.cooldown_seconds,
            "parameters": dict(self.parameters),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResponsePolicy":
        if not isinstance(data, dict):
            return cls(policy_id="default", name="Default", description="")
        return cls(
            policy_id=data.get("policy_id", str(uuid.uuid4())),
            name=data.get("name", "Policy"),
            description=data.get("description", ""),
            condition_severity=list(data.get("condition_severity", ["critical"])),
            condition_rules=list(data.get("condition_rules", [])),
            condition_tactics=list(data.get("condition_tactics", [])),
            action_type=data.get("action_type", "block_ip"),
            auto_execute=bool(data.get("auto_execute", True)),
            cooldown_seconds=int(data.get("cooldown_seconds", 300)),
            parameters=dict(data.get("parameters", {})),
        )


@dataclass
class ResponseAction:
    """Audited instance of an executed or pending containment/remediation action."""
    action_id: str = field(default_factory=lambda: f"ACT-{uuid.uuid4().hex[:8].upper()}")
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    action_type: str = "block_ip"
    target: str = ""  # IP address, filepath, username, or session ID
    status: str = "executed"
    reason: str = ""
    incident_id: Optional[str] = None
    detection_id: Optional[str] = None
    policy_id: Optional[str] = None
    performed_by: str = "automated_engine"
    revert_data: Dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "timestamp": self.timestamp,
            "action_type": self.action_type,
            "target": self.target,
            "status": self.status,
            "reason": self.reason,
            "incident_id": self.incident_id,
            "detection_id": self.detection_id,
            "policy_id": self.policy_id,
            "performed_by": self.performed_by,
            "revert_data": dict(self.revert_data),
            "error_message": self.error_message,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResponseAction":
        if not isinstance(data, dict):
            return cls()
        return cls(
            action_id=data.get("action_id", f"ACT-{uuid.uuid4().hex[:8].upper()}"),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            action_type=data.get("action_type", "block_ip"),
            target=data.get("target", ""),
            status=data.get("status", "executed"),
            reason=data.get("reason", ""),
            incident_id=data.get("incident_id"),
            detection_id=data.get("detection_id"),
            policy_id=data.get("policy_id"),
            performed_by=data.get("performed_by", "automated_engine"),
            revert_data=dict(data.get("revert_data", {})),
            error_message=data.get("error_message"),
            metadata=dict(data.get("metadata", {})),
        )

    def to_json(self, indent: Optional[int] = None) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
