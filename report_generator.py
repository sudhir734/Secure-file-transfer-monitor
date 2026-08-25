"""
Report Generator for Secure File Transfer Monitoring System.
Produces security audit reports and summaries from database records.
"""

import json
import os
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List
from pathlib import Path

from config import Config
from database import Database
from logger import StructuredLogger


class ReportGenerator:
    """Generates security audit reports."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.report_dir = Path(config.log.path) / "reports"
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def generate_audit_report(self, hours: int = 24) -> str:
        """Generate a comprehensive audit report."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        report_file = self.report_dir / f"audit_report_{timestamp}.md"
        
        stats = self.db.get_dashboard_stats()
        security = self.db.get_security_summary(hours=hours)
        recent_alerts = self.db.get_unacknowledged_alerts(limit=50)
        
        content = [
            "# SFTM Security Audit Report",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            f"Report Period: Last {hours} hours",
            "",
            "## 1. Executive Summary",
            f"- Total Transfers: {sum(d.get('total_transfers', 0) for d in stats.get('transfers', {}).values())}",
            f"- Failed Transfers: {security['failed_transfers']}",
            f"- High Severity Alerts: {security['high_severity_alerts']}",
            f"- Invalid Encryptions: {security['invalid_encryptions']}",
            "",
            "## 2. Protocol Statistics",
            "| Protocol | Total | Completed | Failed | Bytes |",
            "|----------|-------|-----------|--------|-------|",
        ]
        
        for protocol, data in stats.get("transfers", {}).items():
            content.append(
                f"| {protocol} | {data.get('total_transfers', 0)} | "
                f"{data.get('completed', 0)} | {data.get('failed', 0)} | "
                f"{data.get('total_bytes', 0)} |"
            )
            
        content.extend([
            "",
            "## 3. High Severity Alerts",
            "| Timestamp | Category | Message | Protocol |",
            "|-----------|----------|---------|----------|",
        ])
        
        for alert in recent_alerts:
            if alert.get("severity") in ["high", "critical"]:
                content.append(
                    f"| {alert.get('timestamp')[:19]} | {alert.get('category')} | "
                    f"{alert.get('message')} | {alert.get('protocol')} |"
                )
                
        content.extend([
            "",
            "## 4. System Status",
            f"- Database Path: {self.config.database.path}",
            f"- Log Level: {self.config.log.level}",
            "- Enabled Monitors:",
            f"  - SFTP: {'Enabled' if self.config.sftp.enabled else 'Disabled'}",
            f"  - FTP: {'Enabled' if self.config.ftp.enabled else 'Disabled'}",
            f"  - HTTPS: {'Enabled' if self.config.https.enabled else 'Disabled'}",
            f"  - FS Monitor: {'Enabled' if self.config.fs_monitor.enabled else 'Disabled'}",
        ])
        
        with open(report_file, "w") as f:
            f.write("\n".join(content))
            
        return str(report_file)

    def generate_transfer_history(self, username: str, limit: int = 100) -> str:
        """Generate transfer history for a specific user."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        report_file = self.report_dir / f"user_history_{username}_{timestamp}.md"
        
        transfers = self.db.get_transfers_by_user(username, limit=limit)
        
        content = [
            f"# Transfer History for User: {username}",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            "",
            "| Timestamp | Protocol | Filename | Status | Direction |",
            "|-----------|----------|----------|--------|-----------|",
        ]
        
        for t in transfers:
            content.append(
                f"| {t.get('timestamp')[:19]} | {t.get('protocol')} | "
                f"{t.get('filename')} | {t.get('status')} | {t.get('direction')} |"
            )
            
        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(content))
            
        return str(report_file)

    def generate_incident_report(self, incident_id: str, output_format: str = "markdown") -> str:
        """
        Generate a complete forensic Incident Investigation Report.
        
        Outputs formatted Markdown (.md) or JSON (.json).
        """
        incident = self.db.get_incident_by_id(incident_id)
        if not incident:
            raise ValueError(f"Incident '{incident_id}' not found in database.")

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        if output_format.lower() == "json":
            report_file = self.report_dir / f"incident_{incident_id}_{timestamp}.json"
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(incident, f, indent=2, default=str)
            return str(report_file)

        report_file = self.report_dir / f"incident_{incident_id}_{timestamp}.md"
        evidence = incident.get("evidence", {})
        timeline = incident.get("timeline", [])

        md = [
            f"# SFTM Forensic Incident Investigation Report: {incident_id}",
            f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
            f"**Report ID:** `REP-{timestamp}`",
            "",
            "## 1. Incident Overview",
            f"- **Incident ID:** `{incident.get('incident_id')}`",
            f"- **Title:** {incident.get('title')}",
            f"- **Severity:** **{str(incident.get('severity')).upper()}**",
            f"- **Status:** `{incident.get('status')}`",
            f"- **Risk Score:** `{incident.get('risk_score')}/100`",
            f"- **Time Active:** `{incident.get('timestamp_start')}` to `{incident.get('timestamp_end')}`",
            "",
            "## 2. Attributed Entities & Endpoints",
            f"- **Primary User / Account:** `{incident.get('primary_user') or 'N/A'}`",
            f"- **Primary Source IP:** `{incident.get('primary_source_ip') or 'N/A'}`",
            f"- **Primary Destination IP:** `{incident.get('primary_destination_ip') or 'N/A'}`",
            f"- **Associated Processes:** {', '.join(f'`{p}`' for p in evidence.get('processes', [])) or 'None'}",
            "",
            "## 3. Chronological Incident Timeline",
            "| Timestamp (UTC) | Stage | Description | User | Source IP | Destination | Resource / Hash |",
            "|---|---|---|---|---|---|---|",
        ]

        for entry in timeline:
            ts = entry.get("timestamp", "")[:19]
            stage = entry.get("stage_name", "")
            desc = entry.get("description", "")
            u = entry.get("user") or "-"
            src = entry.get("source_ip") or "-"
            dst = entry.get("destination_ip") or "-"
            res = entry.get("resource") or entry.get("hash_value") or "-"
            md.append(f"| {ts} | **{stage}** | {desc} | {u} | {src} | {dst} | `{res[:30]}` |")

        md.extend([
            "",
            "## 4. Detection Rules & MITRE ATT&CK Mapping",
            f"- **Triggered Detection Rules:** {', '.join(f'`{r}`' for r in incident.get('detection_rules', [])) or 'None'}",
            f"- **MITRE ATT&CK Tactics:** {', '.join(f'**{t}**' for t in incident.get('mitre_tactics', [])) or 'None'}",
            f"- **MITRE ATT&CK Techniques:** {', '.join(f'`{tech}`' for tech in incident.get('mitre_techniques', [])) or 'None'}",
            "",
            "## 5. Forensic Evidence Container",
            f"- **Event Records Correlated:** `{len(evidence.get('event_ids', []))}`",
            f"- **Total Cumulative Bytes:** `{evidence.get('total_bytes', 0)} bytes`",
            "- **Files Involved:**",
        ])

        for f_name in evidence.get("filenames", []):
            md.append(f"  - `{f_name}`")
        if not evidence.get("filenames"):
            md.append("  - *No specific files recorded*")

        md.extend([
            "- **Cryptographic Hashes (SHA-256):**",
        ])
        for h in evidence.get("hashes", []):
            md.append(f"  - `{h}`")
        if not evidence.get("hashes"):
            md.append("  - *No hashes recorded*")

        md.extend([
            "",
            "## 6. Analyst Notes & Investigation Conclusion",
            f"- **Analyst Notes:** {incident.get('analyst_notes') or 'None'}",
            f"- **Conclusion:** {incident.get('conclusion') or 'Investigation ongoing.'}",
            "",
            "---",
            "*Report generated automatically by SFTM Forensics & Reporting Subsystem.*",
        ])

        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(md))

        return str(report_file)

    def generate_mitre_report(self) -> str:
        """Generate a complete MITRE ATT&CK Coverage & Gap report."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        report_file = self.report_dir / f"mitre_coverage_{timestamp}.md"

        from core.mitre_mapper import MitreMatrix
        from core.rules_catalog import get_default_rules

        rules = get_default_rules()
        monitored = [r.mitre_technique for r in rules if r.mitre_technique]
        db_summary = self.db.get_mitre_coverage_summary()
        observed = {t["technique"]: t["count"] for t in db_summary.get("techniques", [])}

        coverage = MitreMatrix.evaluate_coverage(monitored, observed)

        md = [
            "# SFTM MITRE ATT&CK Coverage & Gap Report",
            f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
            f"**Total Techniques Defined:** `{coverage['total_techniques']}`",
            f"**Active Monitored Techniques:** `{coverage['monitored_techniques_count']}`",
            f"**Coverage Percentage:** `{coverage['coverage_percentage']:.1f}%`",
            "",
            "## 1. Tactical Coverage Breakdown",
            "| Tactic | Covered / Total | Techniques Monitored |",
            "|---|---|---|",
        ]

        for tactic, data in coverage.get("tactics_breakdown", {}).items():
            tech_str = ", ".join(f"`{t['technique_id']}` ({t['observed_detections']} hits)" for t in data["techniques"] if t["is_monitored"]) or "*None*"
            md.append(f"| **{tactic}** | {data['covered_techniques']}/{data['total_techniques']} | {tech_str} |")

        md.extend([
            "",
            "## 2. Unmonitored Technique Gaps",
            "| Technique ID | Technique Name | Tactic | Detection Guidance |",
            "|---|---|---|---|",
        ])

        for gap in coverage.get("gaps", []):
            md.append(f"| `{gap['technique_id']}` | {gap['name']} | {gap['tactic']} | {gap.get('detection_guidance', '')[:40]}... |")

        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(md))

        return str(report_file)

