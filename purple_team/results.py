"""
Purple Team Results and Coverage Report Formatter for SFTM.
"""

from typing import Dict, Any
from purple_team.models import PurpleReport, PurpleResult

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
except ImportError:
    Console = None


def format_terminal_report(report: PurpleReport) -> None:
    """Print beautifully formatted Purple Team validation report to terminal."""
    if Console:
        console = Console()
        table = Table(
            title=f"[PURPLE TEAM] SFTM Detection Validation Report ({report.timestamp[:19]} UTC)",
            box=box.ROUNDED,
            header_style="bold cyan",
        )
        table.add_column("Scenario ID", style="bold yellow", width=12)
        table.add_column("Scenario Name", width=32)
        table.add_column("MITRE Tech", style="cyan", width=12)
        table.add_column("Tactic", width=18)
        table.add_column("Observed", justify="right", width=10)
        table.add_column("Detected", justify="center", width=10)
        table.add_column("Result", justify="center", width=10)

        for res in report.results:
            det_text = "[green]YES[/green]" if res.detected else "[red]NO[/red]"
            res_style = "bold green" if res.result == "PASS" else "bold red"
            table.add_row(
                res.scenario_id,
                res.scenario_name,
                res.mitre_technique,
                res.mitre_tactic,
                str(res.observed_detections),
                det_text,
                f"[{res_style}]{res.result}[/{res_style}]",
            )

        console.print("\n")
        console.print(table)

        summary_text = Text()
        summary_text.append(f"Total Exercises: {report.total_scenarios} | ", style="bold")
        summary_text.append(f"Detected: {report.detected_count} | ", style="green bold")
        summary_text.append(f"Passed: {report.passed_count} | ", style="cyan bold")
        summary_text.append(
            f"Detection Coverage: {report.coverage_percentage:.1f}%\n",
            style="bold yellow" if report.coverage_percentage < 100 else "bold green",
        )
        console.print(Panel(summary_text, title="Detection Validation Coverage", border_style="cyan"))
        console.print("\n")
    else:
        # Plain text fallback
        print("\n" + "=" * 70)
        print(f" SFTM Purple Team Detection Validation Report ({report.timestamp})")
        print("=" * 70)
        for res in report.results:
            status = "PASS" if res.result == "PASS" else "FAIL"
            print(f" [{status}] {res.scenario_id}: {res.scenario_name} -> {res.mitre_technique} ({res.mitre_tactic})")
        print("-" * 70)
        print(f" Detection Coverage: {report.coverage_percentage:.1f}% ({report.detected_count}/{report.total_scenarios} detected)")
        print("=" * 70 + "\n")


def format_markdown_report(report: PurpleReport) -> str:
    """Generate GitHub-flavored Markdown report."""
    md = [
        f"# Purple Team Detection Validation Report",
        f"**Timestamp:** `{report.timestamp}`",
        f"**Detection Coverage:** `{report.coverage_percentage:.1f}%` ({report.detected_count}/{report.total_scenarios})",
        "",
        "| Scenario ID | Scenario Name | MITRE Technique | Tactic | Detected | Result |",
        "|---|---|---|---|---|---|",
    ]
    for r in report.results:
        det = "✅ YES" if r.detected else "❌ NO"
        res = "**PASS**" if r.result == "PASS" else "**FAIL**"
        md.append(f"| `{r.scenario_id}` | {r.scenario_name} | `{r.mitre_technique}` | {r.mitre_tactic} | {det} | {res} |")
    return "\n".join(md)
