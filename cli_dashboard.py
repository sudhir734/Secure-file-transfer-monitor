"""
SOC Operations Dashboard for Secure File Transfer Monitoring System (SFTM).
Real-time terminal SOC dashboard visualizing incidents, MITRE ATT&CK coverage,
Purple Team validation metrics, and live telemetry using Rich.
"""

import asyncio
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from contextlib import contextmanager

try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.panel import Panel
    from rich.table import Table
    from rich.tree import Tree
    from rich.live import Live
    from rich.text import Text
    from rich.style import Style
    from rich import box
except ImportError:
    Console = None

from config import Config
from database import Database
from logger import StructuredLogger


class Dashboard:
    """Real-time CLI SOC Operations dashboard."""

    def __init__(
        self,
        config: Config,
        db: Database,
        logger: StructuredLogger,
    ):
        self.config = config
        self.db = db
        self.logger = logger
        self.console = Console() if Console else None
        self._running = False
        self._refresh_rate = config.dashboard.refresh_rate

    def create_layout(self) -> Layout:
        """Create the modernized SOC dashboard layout."""
        layout = Layout()
        layout.split(
            Layout(name="header", size=3),
            Layout(name="soc_banner", size=4),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )
        layout["body"].split(
            Layout(name="left", ratio=1),
            Layout(name="right", ratio=1),
        )
        layout["left"].split_column(
            Layout(name="incidents", ratio=1),
            Layout(name="transfers", ratio=1),
        )
        layout["right"].split_column(
            Layout(name="detections", ratio=1),
            Layout(name="mitre_purple", ratio=1),
        )
        return layout

    def update_header(self, layout: Layout) -> None:
        """Update the header panel."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        title = Text.from_markup(
            "[bold cyan]SFTM CYBERSECURITY OPERATIONS CENTER[/bold cyan] | "
            f"[dim]Live Telemetry Engine[/dim] | "
            f"[dim]Time: {now}[/dim]"
        )
        layout["header"].update(Panel(title, subtitle="SOC Dashboard v0.2", border_style="cyan"))

    def update_soc_banner(self, layout: Layout) -> None:
        """Update top-level SOC operations metrics banner."""
        # Query real database records
        detections = self.db.get_recent_detections(limit=500)
        critical_count = sum(1 for d in detections if d.get("severity") == "critical")
        high_count = sum(1 for d in detections if d.get("severity") == "high")
        medium_count = sum(1 for d in detections if d.get("severity") == "medium")
        low_count = sum(1 for d in detections if d.get("severity") == "low")

        stats = self.db.get_dashboard_stats()
        security = self.db.get_security_summary(hours=24)
        purple_metrics = self.db.get_detection_coverage_metrics()

        coverage_str = (
            f"{purple_metrics['detection_coverage_percentage']:.1f}%"
            if purple_metrics.get("total_scenarios_tested", 0) > 0
            else "N/A (No tests run)"
        )

        table = Table(box=box.HORIZONTALS, show_header=True, header_style="bold")
        table.add_column("CRITICAL", justify="center", style="bold red")
        table.add_column("HIGH", justify="center", style="bold orange1")
        table.add_column("MEDIUM", justify="center", style="bold yellow")
        table.add_column("LOW", justify="center", style="bold blue")
        table.add_column("Active Sessions", justify="center", style="cyan")
        table.add_column("Failed Transfers", justify="center", style="red")
        table.add_column("Integrity Violations", justify="center", style="yellow")
        table.add_column("Detection Coverage", justify="center", style="bold green")

        table.add_row(
            str(critical_count),
            str(high_count),
            str(medium_count),
            str(low_count),
            str(stats.get("active_sessions", 0)),
            str(security.get("failed_transfers", 0)),
            str(security.get("invalid_encryptions", 0)),
            coverage_str,
        )

        layout["soc_banner"].update(Panel(table, title="[bold]SOC Incident & Security Posture Overview[/bold]", border_style="blue"))

    def update_incidents(self, layout: Layout) -> None:
        """Update recent incidents and timelines panel."""
        incidents = self.db.get_incidents(limit=5)
        table = Table(title="Correlated Security Incidents", box=box.ROUNDED)
        table.add_column("Incident ID", style="bold yellow", width=14)
        table.add_column("Severity", width=10)
        table.add_column("Risk", justify="right", width=6)
        table.add_column("User", width=14)
        table.add_column("Events", justify="right", width=8)
        table.add_column("Status", width=12)

        for inc in incidents:
            sev = inc.get("severity", "medium")
            sev_color = "red" if sev == "critical" else "orange1" if sev == "high" else "yellow"
            status_style = "green" if inc.get("status") == "resolved" else "bold red"
            table.add_row(
                inc.get("incident_id", ""),
                f"[{sev_color}]{sev.upper()}[/{sev_color}]",
                str(inc.get("risk_score", 0)),
                inc.get("primary_user") or "N/A",
                str(len(inc.get("timeline", []))),
                f"[{status_style}]{inc.get('status', 'open')}[/{status_style}]",
            )

        if not incidents:
            table.add_row("-", "[dim]No active incidents[/dim]", "-", "-", "-", "-")

        layout["incidents"].update(Panel(table, border_style="red"))

    def update_transfers(self, layout: Layout) -> None:
        """Update recent transfers panel."""
        transfers = self.db.get_recent_transfers(limit=8)
        table = Table(title="Recent Telemetry / File Movement", box=box.ROUNDED)
        table.add_column("Time", style="dim", width=10)
        table.add_column("Proto", width=7)
        table.add_column("User", width=12)
        table.add_column("File", width=20)
        table.add_column("Size", justify="right", width=9)
        table.add_column("Status", width=10)

        for t in transfers:
            time_str = t.get("timestamp", "")[11:19] if t.get("timestamp") else ""
            status_style = "green" if t.get("status") == "completed" else "red"
            table.add_row(
                time_str,
                t.get("protocol", ""),
                t.get("username") or "N/A",
                (t.get("filename") or "")[:18],
                self._format_bytes(t.get("file_size", 0)),
                f"[{status_style}]{t.get('status', 'unknown')}[/{status_style}]",
            )

        if not transfers:
            table.add_row("-", "[dim]No transfers[/dim]", "-", "-", "-", "-")

        layout["transfers"].update(Panel(table, border_style="cyan"))

    def update_detections(self, layout: Layout) -> None:
        """Update active detections panel."""
        detections = self.db.get_recent_detections(limit=8)
        table = Table(title="Active Detections & Alerts", box=box.ROUNDED)
        table.add_column("Rule ID", style="bold yellow", width=14)
        table.add_column("Sev", width=8)
        table.add_column("MITRE Tech", style="cyan", width=11)
        table.add_column("Message", width=26)

        for d in detections:
            sev = d.get("severity", "medium")
            sev_color = "red" if sev == "critical" else "orange1" if sev == "high" else "yellow"
            table.add_row(
                d.get("rule_id", ""),
                f"[{sev_color}]{sev[:4].upper()}[/{sev_color}]",
                d.get("mitre_technique") or "N/A",
                (d.get("message") or "")[:24],
            )

        if not detections:
            table.add_row("-", "[dim]No active detections[/dim]", "-", "-")

        layout["detections"].update(Panel(table, border_style="orange1"))

    def update_mitre_purple(self, layout: Layout) -> None:
        """Update MITRE coverage and Purple Team validation panel."""
        mitre_summary = self.db.get_mitre_coverage_summary()
        purple_metrics = self.db.get_detection_coverage_metrics()

        tree = Tree("[bold cyan]MITRE ATT&CK & Detection Validation[/bold cyan]")
        
        # Purple team metrics branch
        pt_branch = tree.add(f"Purple Team Coverage: [bold green]{purple_metrics.get('detection_coverage_percentage', 0):.1f}%[/bold green]")
        pt_branch.add(f"Tested Scenarios: {purple_metrics.get('total_scenarios_tested', 0)}")
        pt_branch.add(f"Detected: {purple_metrics.get('detected_scenarios', 0)} | Passed: {purple_metrics.get('passed_scenarios', 0)}")

        # MITRE coverage branch
        mitre_branch = tree.add(f"MITRE Detections: {mitre_summary.get('total_detections', 0)}")
        for tech in mitre_summary.get("techniques", [])[:3]:
            mitre_branch.add(f"{tech['technique']} ({tech['tactic']}): {tech['count']} hits")

        layout["mitre_purple"].update(Panel(tree, border_style="magenta"))

    def update_footer(self, layout: Layout) -> None:
        """Update footer panel."""
        footer_text = Text.from_markup(
            "[dim]Commands: python main.py [start | purple | incidents | mitre | report] | "
            "DB: SQLite (data/monitor.db) | "
            "Press Ctrl+C to exit[/dim]"
        )
        layout["footer"].update(Panel(footer_text, border_style="dim"))

    def _format_bytes(self, size: int) -> str:
        """Format bytes to human-readable string."""
        if not size or size <= 0:
            return "0 B"
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"

    def render(self) -> Layout:
        """Render complete SOC operations dashboard."""
        layout = self.create_layout()
        self.update_header(layout)
        self.update_soc_banner(layout)
        self.update_incidents(layout)
        self.update_transfers(layout)
        self.update_detections(layout)
        self.update_mitre_purple(layout)
        self.update_footer(layout)
        return layout

    async def run(self) -> None:
        """Run the live dashboard."""
        if not self.console:
            self.logger.error("Rich library not installed, dashboard disabled")
            return

        self._running = True
        self.logger.info("Starting SOC Dashboard")

        try:
            with Live(self.render(), console=self.console, refresh_per_second=1) as live:
                while self._running:
                    await asyncio.sleep(self._refresh_rate)
                    live.update(self.render())
        except KeyboardInterrupt:
            self._running = False
            self.logger.info("Dashboard stopped by user")

    def stop(self) -> None:
        """Stop the dashboard."""
        self._running = False

    def display_summary(self) -> None:
        """Display a one-time SOC summary."""
        if not self.console:
            return

        self.console.print("\n[bold cyan]=== SFTM SOC Operations Summary ===[/bold cyan]\n")
        self.console.print(self.render())
