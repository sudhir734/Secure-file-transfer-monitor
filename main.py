#!/usr/bin/env python3
"""
Secure File Transfer Monitoring System - Main Entry Point
Orchestrates all monitoring components and provides CLI interface.
"""

import argparse
import asyncio
import signal
import sys
from pathlib import Path
from typing import Optional

from config import Config
from database import Database
from logger import get_logger, LogConfig
from sftp_monitor import SFTPListener
from ftp_monitor import FTPListener
from https_monitor import HTTPSListener
from encryption_auditor import EncryptionAuditor
from access_logger import AccessLogger
from integrity_checker import IntegrityChecker
from alert_engine import AlertEngine
from cli_dashboard import Dashboard
from fs_monitor import FileSystemMonitor
from report_generator import ReportGenerator
from core.event_bus import EventBus
from models.security_event import SecurityEvent


class Application:
    """Main application orchestrator."""

    def __init__(self, config: Config):
        self.config = config
        self.config.ensure_dirs()

        # Initialize core components
        self.db = Database(config.database.path)
        self.logger = get_logger(config.log)
        self.event_bus = EventBus(logger=self.logger.logger if hasattr(self.logger, "logger") else None)

        # Initialize security modules
        self.alert_engine = AlertEngine(config, self.db, self.logger)
        
        # Subscribe alert engine to event bus
        self.event_bus.subscribe(self.alert_engine.handle_security_event)

        # Initialize monitors
        self.sftp_listener = SFTPListener(
            config, self.db, self.logger,
            on_transfer=self._on_transfer,
            on_alert=self._on_alert,
        )
        self.ftp_listener = FTPListener(
            config, self.db, self.logger,
            on_transfer=self._on_transfer,
            on_alert=self._on_alert,
        )
        self.https_listener = HTTPSListener(
            config, self.db, self.logger,
            on_transfer=self._on_transfer,
            on_alert=self._on_alert,
        )

        self.encryption_auditor = EncryptionAuditor(
            config, self.db, self.logger,
            on_alert=self._on_alert,
        )
        self.access_logger = AccessLogger(
            config, self.db, self.logger,
            on_alert=self._on_alert,
        )
        self.integrity_checker = IntegrityChecker(
            config, self.db, self.logger,
            on_alert=self._on_alert,
        )

        # Initialize dashboard
        self.dashboard = Dashboard(config, self.db, self.logger)

        # Initialize FS monitor with event bus integration
        self.fs_monitor = FileSystemMonitor(
            config, self.db, self.logger,
            on_event=self._on_transfer,
            on_alert=self._on_alert,
            event_bus=self.event_bus,
        )

        # Initialize report generator
        self.report_generator = ReportGenerator(config, self.db, self.logger)

        # Initialize Behavioral Incident Correlator
        from core.incident_correlator import IncidentCorrelator
        self.incident_correlator = IncidentCorrelator(config, self.db, self.logger)
        self.event_bus.subscribe(self.incident_correlator.process_event)
        self.alert_engine.detection_engine.register_callback(self.incident_correlator.process_detection)

        # State
        self._running = False
        self._tasks: list = []

    def _on_transfer(self, transfer_data: dict) -> None:
        """Handle transfer event."""
        self.alert_engine.evaluate(transfer_data)

    def _on_alert(self, alert_data: dict) -> None:
        """Handle alert event."""
        self.alert_engine.evaluate(alert_data)

    async def start_monitors(self) -> None:
        """Start all protocol monitors."""
        self.logger.info("Starting all monitors")

        tasks = []
        if self.config.sftp.enabled:
            tasks.append(asyncio.create_task(self.sftp_listener.start()))
        if self.config.ftp.enabled:
            tasks.append(asyncio.create_task(self.ftp_listener.start()))
        if self.config.https.enabled:
            tasks.append(asyncio.create_task(self.https_listener.start()))
        
        if self.config.fs_monitor.enabled:
            # FileSystemMonitor uses its own observer thread, we run start in executor
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self.fs_monitor.start)

        self._tasks.extend(tasks)
        self._running = True

        self.logger.info(f"Started {len(tasks)} monitors")

    async def stop_monitors(self) -> None:
        """Stop all protocol monitors."""
        self.logger.info("Stopping all monitors")
        self._running = False

        # Signal stop to components
        await self.sftp_listener.stop()
        await self.ftp_listener.stop()
        await self.https_listener.stop()

        if self.config.fs_monitor.enabled:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self.fs_monitor.stop)

        # Gather remaining tasks and wait for them to finish/cancel
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

        self._tasks.clear()

    async def run_monitoring(self) -> None:
        """Run the main monitoring loop."""
        await self.start_monitors()

        try:
            while self._running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop_monitors()

    async def run_dashboard(self) -> None:
        """Run the CLI dashboard."""
        await self.dashboard.run()

    def show_status(self) -> None:
        """Show current monitoring status."""
        stats = self.db.get_dashboard_stats()
        security = self.db.get_security_summary()

        print("\n=== Secure File Transfer Monitor Status ===\n")
        print(f"Database: {self.config.database.path}")
        print(f"Log Path: {self.config.log.path}")
        print()
        print("Protocol Status:")
        print(f"  SFTP:       {'Enabled' if self.config.sftp.enabled else 'Disabled'}")
        print(f"  FTP:        {'Enabled' if self.config.ftp.enabled else 'Disabled'}")
        print(f"  HTTPS:      {'Enabled' if self.config.https.enabled else 'Disabled'}")
        print(f"  FS Monitor: {'Enabled' if self.config.fs_monitor.enabled else 'Disabled'}")
        print()
        print("Statistics (24h):")
        for protocol, data in stats.get("transfers", {}).items():
            print(f"  {protocol}: {data.get('total_transfers', 0)} transfers")
        print()
        print("Security Summary:")
        print(f"  Failed Transfers:   {security['failed_transfers']}")
        print(f"  High Alerts:        {security['high_severity_alerts']}")
        print(f"  Invalid Encryptions:{security['invalid_encryptions']}")
        print()

    def show_alerts(self, limit: int = 20) -> None:
        """Show recent alerts."""
        alerts = self.db.get_unacknowledged_alerts(limit=limit)

        print("\n=== Recent Alerts ===\n")
        if not alerts:
            print("No unacknowledged alerts")
            return

        for alert in alerts:
            severity = alert.get("severity", "unknown").upper()
            print(f"[{severity}] {alert.get('category')}")
            print(f"  Message: {alert.get('message')}")
            print(f"  Time: {alert.get('timestamp')}")
            print(f"  Protocol: {alert.get('protocol')}")
            print()

    def acknowledge_alert(self, alert_id: int, user: str) -> bool:
        """Acknowledge an alert."""
        return self.db.acknowledge_alert(alert_id, user)

    def run_integrity_check(self, file_path: str, expected_hash: str) -> bool:
        """Run integrity check on a file."""
        verified, error = self.integrity_checker.verify_integrity(
            file_path, expected_hash
        )
        if verified:
            print(f"✓ Integrity verified: {file_path}")
        else:
            print(f"✗ Integrity check failed: {error}")
        return verified

    def run_encryption_audit(self) -> dict:
        """Run encryption audit on all protocols."""
        results = self.encryption_auditor.audit_all_protocols()
        print("\n=== Encryption Audit Results ===\n")
        print(f"Total Audited: {results['summary']['total_audited']}")
        print(f"Valid: {results['summary']['valid']}")
        print(f"Invalid: {results['summary']['invalid']}")
        print()
        for protocol, result in results['protocols'].items():
            status = "[+] Valid" if result['is_valid'] else "[-] Invalid"
            print(f"{protocol}: {status}")
            if result.get('validation_error'):
                print(f"  Error: {result['validation_error']}")
        print()
        return results

    def show_incidents(self, limit: int = 20) -> None:
        """Display recent correlated security incidents."""
        incidents = self.db.get_incidents(limit=limit)
        print(f"\n=== SFTM Security Incidents ({len(incidents)}) ===\n")
        if not incidents:
            print("No security incidents recorded.")
            return

        for inc in incidents:
            print(f"Incident ID:  {inc.get('incident_id')}")
            print(f"  Title:      {inc.get('title')}")
            print(f"  Severity:   {str(inc.get('severity')).upper()} (Risk Score: {inc.get('risk_score')}/100)")
            print(f"  Status:     {inc.get('status')}")
            print(f"  User:       {inc.get('primary_user') or 'N/A'}")
            print(f"  Source IP:  {inc.get('primary_source_ip') or 'N/A'}")
            print(f"  Time Span:  {inc.get('timestamp_start')} -> {inc.get('timestamp_end')}")
            print(f"  Rules:      {', '.join(inc.get('detection_rules', []))}")
            print(f"  Tactics:    {', '.join(inc.get('mitre_tactics', []))}")
            print(f"  Timeline:   {len(inc.get('timeline', []))} events")
            print()

    def show_incident_detail(self, incident_id: str) -> None:
        """Display detailed timeline and forensic evidence for a single incident."""
        inc = self.db.get_incident_by_id(incident_id)
        if not inc:
            print(f"Incident '{incident_id}' not found.")
            return

        print(f"\n========================================================")
        print(f" INCIDENT DOSSIER: {inc.get('incident_id')}")
        print(f"========================================================")
        print(f" Title:       {inc.get('title')}")
        print(f" Severity:    {str(inc.get('severity')).upper()}")
        print(f" Risk Score:  {inc.get('risk_score')}/100")
        print(f" Status:      {inc.get('status')}")
        print(f" User:        {inc.get('primary_user') or 'N/A'}")
        print(f" Source IP:   {inc.get('primary_source_ip') or 'N/A'}")
        print(f" Destination: {inc.get('primary_destination_ip') or 'N/A'}")
        print(f" Time Range:  {inc.get('timestamp_start')} to {inc.get('timestamp_end')}")
        print(f"\n--- Chronological Attack Timeline ({len(inc.get('timeline', []))} steps) ---")
        for i, step in enumerate(inc.get("timeline", []), 1):
            ts = step.get("timestamp", "")[:19]
            stage = step.get("stage_name", "")
            desc = step.get("description", "")
            u = step.get("user") or "-"
            tech = step.get("mitre_technique") or "-"
            print(f" {i:02d}. [{ts}] [{stage}] {desc} (User: {u}, Tech: {tech})")

        print(f"\n--- Forensic Evidence ---")
        ev = inc.get("evidence", {})
        print(f" Total Bytes: {ev.get('total_bytes', 0)} bytes")
        print(f" Files:       {', '.join(ev.get('filenames', [])) or 'None'}")
        print(f" Hashes:      {', '.join(ev.get('hashes', [])) or 'None'}")
        print(f" Processes:   {', '.join(ev.get('processes', [])) or 'None'}")
        print(f" Notes:       {inc.get('analyst_notes')}")
        print(f" Conclusion:  {inc.get('conclusion')}")
        print(f"========================================================\n")

    def show_mitre_matrix(self) -> None:
        """Display MITRE ATT&CK coverage matrix."""
        from core.mitre_mapper import MitreMatrix
        from core.rules_catalog import get_default_rules

        rules = get_default_rules()
        monitored = [r.mitre_technique for r in rules if r.mitre_technique]
        db_summary = self.db.get_mitre_coverage_summary()
        observed = {t["technique"]: t["count"] for t in db_summary.get("techniques", [])}

        coverage = MitreMatrix.evaluate_coverage(monitored, observed)

        print(f"\n=== SFTM MITRE ATT&CK Matrix & Coverage ===")
        print(f"Monitored Techniques: {coverage['monitored_techniques_count']}/{coverage['total_techniques']} ({coverage['coverage_percentage']:.1f}% coverage)\n")

        for tactic, data in coverage.get("tactics_breakdown", {}).items():
            print(f"[{tactic.upper()}] ({data['covered_techniques']}/{data['total_techniques']} covered)")
            for t in data["techniques"]:
                status = "[MONITORED]" if t["is_monitored"] else "[GAP]      "
                hits = f"({t['observed_detections']} detections)" if t["observed_detections"] > 0 else ""
                print(f"  {status} {t['technique_id']:<10} {t['name']} {hits}")
            print()


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Secure File Transfer Monitoring System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s start          Start all monitors
  %(prog)s dashboard      Run the CLI SOC dashboard
  %(prog)s status         Show monitoring status
  %(prog)s alerts         Show recent alerts
  %(prog)s incidents      Show correlated security incidents
  %(prog)s incident ID    Show forensic incident timeline
  %(prog)s mitre          Show MITRE ATT&CK matrix coverage
  %(prog)s purple         Run Purple Team detection validation
  %(prog)s demo           Run 8-step live reproducible demonstration
  %(prog)s emulate        Run Phase 22 Adversary Emulation Lab & Coverage Matrix
  %(prog)s health         Run Phase 23 Telemetry Health & Pipeline Loss Verification
  %(prog)s tamper-check   Verify SHA-256 integrity baseline of rules and config
  %(prog)s benchmark      Run Phase 24 Throughput, Latency & Capacity Benchmark
  %(prog)s purple-lab     Run Phase 25 Full 10-Step Purple Team Defense Lifecycle
        """,
    )

    parser.add_argument(
        "command",
        nargs="?",
        choices=["start", "dashboard", "status", "alerts", "audit", "integrity", "config", "report", "purple", "incidents", "incident", "mitre", "api", "demo", "regression", "emulate", "health", "tamper-check", "benchmark", "purple-lab"],
        help="Command to run",
    )
    parser.add_argument(
        "extra_arg",
        nargs="?",
        help="Additional argument (e.g. incident ID or file path)",
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=8080,
        help="Port for REST API server",
    )
    parser.add_argument(
        "--config", "-c",
        type=str,
        default=".env",
        help="Path to configuration file",
    )
    parser.add_argument(
        "--limit", "-l",
        type=int,
        default=20,
        help="Limit for list outputs",
    )
    parser.add_argument(
        "--user", "-u",
        type=str,
        default="admin",
        help="Username for acknowledge",
    )
    parser.add_argument(
        "--incident",
        type=str,
        help="Incident ID for report generation",
    )
    parser.add_argument(
        "--format", "-f",
        type=str,
        default="markdown",
        choices=["markdown", "json"],
        help="Report export format",
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress output",
    )

    args = parser.parse_args()

    # If no command given, show help
    if not args.command:
        parser.print_help()
        sys.exit(0)

    return args


async def run_async(app: Application, command: str, args: argparse.Namespace) -> None:
    """Run async commands."""
    if command == "start":
        await app.run_monitoring()
    elif command == "dashboard":
        await app.run_dashboard()


def main() -> None:
    """Main entry point."""
    args = parse_args()

    # Load configuration
    config_path = Path(args.config)
    if not config_path.exists():
        config_path = Path.cwd() / ".env"
        if not config_path.exists():
            config_path = None

    config = Config.load(config_path)

    # Create application
    app = Application(config)

    # Setup signal handlers (if not on Windows)
    def signal_handler():
        app.logger.info("Received shutdown signal")
        app._running = False

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda s, f: signal_handler())
        except Exception:
            pass  # Windows may not support all signals

    # Execute command
    command = args.command

    if command in ["start", "dashboard"]:
        try:
            asyncio.run(run_async(app, command, args))
        except KeyboardInterrupt:
            pass
    elif command == "status":
        app.show_status()
    elif command == "alerts":
        app.show_alerts(args.limit)
    elif command == "incidents":
        app.show_incidents(args.limit)
    elif command == "incident":
        inc_id = args.extra_arg or args.incident
        if not inc_id:
            print("Usage: python main.py incident <INCIDENT_ID>")
            sys.exit(1)
        app.show_incident_detail(inc_id)
    elif command == "mitre":
        app.show_mitre_matrix()
    elif command == "audit":
        app.run_encryption_audit()
    elif command == "integrity":
        if len(sys.argv) < 4:
            print("Usage: sftm integrity <file_path> <expected_hash>")
            sys.exit(1)
        file_path = sys.argv[2]
        expected_hash = sys.argv[3]
        app.run_integrity_check(file_path, expected_hash)
    elif command == "config":
        print(f"Database: {config.database.path}")
        print(f"Log Path: {config.log.path}")
        print(f"Log Level: {config.log.level}")
        print(f"SFTP: {config.sftp.host}:{config.sftp.port}")
        print(f"FTP: {config.ftp.host}:{config.ftp.port}")
        print(f"HTTPS Ports: {config.https.ports}")
    elif command == "report":
        if args.incident:
            report_path = app.report_generator.generate_incident_report(args.incident, output_format=args.format)
            print(f"[+] Forensic incident report generated: {report_path}")
        else:
            report_path = app.report_generator.generate_audit_report()
            print(f"[+] Audit report generated: {report_path}")
    elif command == "purple":
        from purple_team.runner import PurpleRunner
        runner = PurpleRunner(config, app.db, app.logger, app.event_bus)
        runner.run_all(verbose=True)
    elif command == "api":
        from api.server import SftmApiServer
        port = int(getattr(args, "port", 8080) or 8080)
        server = SftmApiServer(config, app.db, port=port)
        server.start(blocking=True)
    elif command == "demo":
        from core.demo_orchestrator import SftmDemoOrchestrator
        orchestrator = SftmDemoOrchestrator(config)
        orchestrator.run_live_demo()
    elif command == "regression":
        from core.regression_runner import DetectionRegressionRunner, DetectionTestCase, TestCaseType
        from tests.test_phase16_detection_regression import TestPhase16DetectionRegression
        import unittest
        suite = unittest.TestLoader().loadTestsFromTestCase(TestPhase16DetectionRegression)
        unittest.TextTestRunner(verbosity=2).run(suite)
    elif command == "emulate":
        from core.emulation_lab import AdversaryEmulationLab
        lab = AdversaryEmulationLab(config, app.db, app.logger)
        print("\n[+] Executing SFTM Adversary Emulation Scenarios (SCN-001 - SCN-008)...")
        results = lab.run_all_scenarios()
        print(lab.generate_coverage_matrix_markdown(results))
    elif command == "health":
        from core.health_monitor import TelemetryHealthMonitor
        monitor = TelemetryHealthMonitor()
        # Report collector and pipeline status
        report = monitor.get_system_health_report()
        import json
        print(json.dumps(report, indent=2))
    elif command == "tamper-check":
        from core.tamper_detector import ArtifactIntegrityGuard
        guard = ArtifactIntegrityGuard(app.logger)
        guard.register_default_baselines()
        report = guard.verify_integrity()
        print(f"\n[+] Cryptographic Integrity Check: {'VALID [PASS]' if report.is_valid else 'TAMPERED [FAIL]'}")
        print(f"    Verified files: {report.verified_files_count}")
        if report.tampered_files:
            print(f"    Tampered files: {report.tampered_files}")
        if report.missing_files:
            print(f"    Missing files: {report.missing_files}")
    elif command == "benchmark":
        from core.benchmark_runner import BenchmarkRunner, WorkloadType
        runner = BenchmarkRunner(config, app.db, app.logger)
        print("\n[+] Running SFTM Performance & Latency Benchmark (500 events)...")
        res = runner.run_benchmark(WorkloadType.MIXED, total_events=500, target_rate_eps=250)
        import json
        print(json.dumps(res.to_dict(), indent=2))
    elif command == "purple-lab":
        from core.purple_lab_environment import PurpleTeamLabEnvironment
        env = PurpleTeamLabEnvironment(config, app.db, app.logger)
        print("\n[+] Executing SFTM 10-Step Master Purple Team Defense Lifecycle...")
        rep = env.run_full_lifecycle(verbose=True)
        print(f"\n[+] Lifecycle Execution Complete: {rep.steps_passed}/{rep.total_steps_executed} steps passed.")
        print(f"    Empirical MITRE ATT&CK Coverage: {rep.detection_coverage_pct}%")


if __name__ == "__main__":
    main()

