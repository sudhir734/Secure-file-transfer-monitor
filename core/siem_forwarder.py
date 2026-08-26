"""
Universal SIEM, CEF, and Syslog Forwarder for SFTM.
Exports telemetry, detections, and security incidents in Common Event Format (CEF)
and RFC 5424 Syslog for ingestion into Splunk, Elastic, Sentinel, and QRadar.
"""

from datetime import datetime, timezone
import json
import logging
import socket
from typing import Dict, Any, Optional, Union

from models.security_event import SecurityEvent
from models.detection_rule import Detection
from models.incident import Incident


class SiemForwarder:
    """
    Formats and forwards security events to enterprise SIEM platforms.
    """

    def __init__(
        self,
        syslog_host: Optional[str] = None,
        syslog_port: int = 514,
        protocol: str = "udp",
    ):
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.protocol = protocol.lower()

    @staticmethod
    def format_cef(
        event: Union[SecurityEvent, Detection, Incident, Dict[str, Any]],
        device_vendor: str = "SFTM",
        device_product: str = "SecureFileTransferMonitor",
        device_version: str = "0.2",
    ) -> str:
        """
        Format an event or incident into ArcSight/Splunk Common Event Format (CEF).
        Syntax: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        """
        if isinstance(event, SecurityEvent):
            sig_id = event.event_type
            name = f"File Transfer Event: {event.action}"
            sev = 7 if event.severity in ["critical", "high"] else 4
            ext = f"src={event.source_ip or ''} dst={event.destination_ip or ''} suser={event.username or ''} fname={event.filename or ''} fsize={event.file_size or 0} act={event.action} proto={event.protocol or ''}"
        elif isinstance(event, Detection):
            sig_id = event.rule_id
            name = event.rule_name
            sev = 10 if event.severity == "critical" else 7 if event.severity == "high" else 4
            tech = event.mitre_technique or ""
            tactic = event.mitre_tactic or ""
            ext = f"msg={event.message} cat={event.category} cs1={tech} cs1Label=MitreTechnique cs2={tactic} cs2Label=MitreTactic flexNumber1={event.risk_score} flexNumber1Label=RiskScore"
        elif isinstance(event, Incident):
            sig_id = event.incident_id
            name = event.title
            sev = 10 if event.severity == "critical" else 8 if event.severity == "high" else 5
            ext = f"suser={event.primary_user or ''} src={event.primary_source_ip or ''} dst={event.primary_destination_ip or ''} msg={event.analyst_notes} flexNumber1={event.risk_score} flexNumber1Label=RiskScore"
        else:
            sig_id = str(event.get("id") or "GENERIC")
            name = str(event.get("message") or "Security Observation")
            sev = 5
            ext = f"msg={name}"

        return f"CEF:0|{device_vendor}|{device_product}|{device_version}|{sig_id}|{name}|{sev}|{ext}"

    @staticmethod
    def format_rfc5424_syslog(
        event: Union[SecurityEvent, Detection, Incident, Dict[str, Any]],
        app_name: str = "sftm",
    ) -> str:
        """Format an event into RFC 5424 standard Syslog format."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        cef_payload = SiemForwarder.format_cef(event)
        # PRI 134 = Facility local0 (16*8) + Severity Informational (6) = 134
        return f"<134>1 {now} sftm-node {app_name} - - - {cef_payload}"

    def send_syslog(self, raw_message: str) -> bool:
        """Transmit message over UDP/TCP socket to remote SIEM."""
        if not self.syslog_host:
            return False

        try:
            data = raw_message.encode("utf-8")
            if self.protocol == "tcp":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(2.0)
                    sock.connect((self.syslog_host, self.syslog_port))
                    sock.sendall(data + b"\n")
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(data, (self.syslog_host, self.syslog_port))
            return True
        except Exception as e:
            logging.error(f"Failed to forward syslog to {self.syslog_host}:{self.syslog_port}: {e}")
            return False
