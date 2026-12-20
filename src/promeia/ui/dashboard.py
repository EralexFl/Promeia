from __future__ import annotations
from datetime import datetime
from typing import Sequence
from packaging.version import parse as parse_version
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from promeia.models.database import Dependency, Project
from promeia.core.auditor.scorer import OUTDATED_THRESHOLDS
from promeia.ui.commons.functions import days_to_string,format_date


def resolve_recommended_version(dep: Dependency) -> str:
    """Resolve recommended version prioritizing fixed security versions over latest available."""
    fixed_versions = [v.fixed_version for v in dep.vulnerabilities if v.fixed_version]
    if fixed_versions:
        try:
            highest_fix = max(fixed_versions, key=parse_version)
            return str(highest_fix)
        except Exception:
            return str(max(fixed_versions))

    if dep.is_outdated and dep.latest_version:
        return str(dep.latest_version)

    return "-"


def get_severity_color(severity: str | None) -> str:
    """Return styling color matching severity and staleness levels."""
    if not severity:
        return "white"
    severity_colors = {
        "critical": "red",
        "high": "red",
        "medium": "yellow",
        "low": "green",
        "stale": "yellow",
        "abandoned": "red",
    }
    return severity_colors.get(severity.lower(), "white")


def render_dashboard(
    project: Project,
    dependencies: Sequence[Dependency] | None = None,
    console: Console | None = None,
) -> None:
    """Render the project security audit summary and dependency table using Rich."""
    console = console or Console()

    score = project.score if project.score is not None else 100
    score_color = "green" if score >= 80 else "yellow" if score >= 50 else "red"
    deps = dependencies if dependencies is not None else list(project.dependencies)

    table_vulnerabilities = Table(title="[bold red]Security Vulnerabilities (OSV)[/]",box=box.ROUNDED,title_justify="left")
    table_vulnerabilities.add_column("Dependency")
    table_vulnerabilities.add_column("Type")
    table_vulnerabilities.add_column("Severity", justify="center")
    table_vulnerabilities.add_column("Vulnerabilities", style="bold")
    table_vulnerabilities.add_column("Patched Version", justify="center")

    table_outdated = Table(title="[bold yellow]Outdated Dependencies[/]", box=box.ROUNDED,title_justify="left")
    table_outdated.add_column("Dependency")
    table_outdated.add_column("Type")
    table_outdated.add_column("Version", justify="center", style="bold")
    table_outdated.add_column("Outdated", style="bold")
    table_outdated.add_column("Days", style="bold")
    table_outdated.add_column("Latest", justify="center", style="bold")

    table_deprecations = Table(title="[bold orange3]Deprecations[/]", box=box.ROUNDED,title_justify="left")
    table_deprecations.add_column("Dependency")
    table_deprecations.add_column("Type")
    table_deprecations.add_column("Status", style="bold")   

    table_stale = Table(title="[bold magenta]Stale Dependencies[/]", box=box.ROUNDED,title_justify="left")
    table_stale.add_column("Dependency")
    table_stale.add_column("Type")
    table_stale.add_column("Stale", style="bold")
    table_stale.add_column("Last Release", justify="center", style="bold")
    table_stale.add_column("Days", style="bold")

    table_wildcards = Table(title="[bold cyan]Wildcards[/]", box=box.ROUNDED,title_justify="left")
    table_wildcards.add_column("Dependency")
    table_wildcards.add_column("Type")
    table_wildcards.add_column("Specifier", style="bold yellow", justify="center")
    table_wildcards.add_column("Recommendation", style="bold cyan")

    for dep in deps:
        if dep.has_vulnerabilities:
            for vulnerability in dep.vulnerabilities:
                table_vulnerabilities.add_row(
                    dep.name,
                    dep.dep_type.upper(),
                    f"[bold {get_severity_color(vulnerability.severity)}]{vulnerability.severity}[/]",
                    vulnerability.osv_id or "-",
                    vulnerability.fixed_version or "-",
                )

        if dep.is_outdated and dep.lag_days:
            for days, level, _ in OUTDATED_THRESHOLDS:
                if dep.lag_days > days:
                    table_outdated.add_row(
                        dep.name,
                        dep.dep_type.upper(),
                        dep.resolved_version or '-',
                        f"[bold {get_severity_color(level)}]{level}[/]",
                        days_to_string(dep.lag_days),
                        dep.latest_version or '-'
                    )
                    break

        if dep.stale is not None:
            level = dep.stale
            table_stale.add_row(
                dep.name,
                dep.dep_type.upper(),
                f"[bold {get_severity_color(level)}]{level}[/]",
                format_date(dep.latest_update),
                days_to_string(dep.last_release_days)
            )

        if dep.is_deprecated:
            table_deprecations.add_row(
                dep.name,
                dep.dep_type.upper(),
                "[bold red]DEPRECATED[/]",
            )

        if dep.version_spec in ("*", "latest"):
            target_ver = dep.resolved_version or dep.latest_version
            table_wildcards.add_row(
                dep.name,
                dep.dep_type.upper(),
                dep.version_spec,
                f"^{target_ver}"
            )

    summary_text = (
        f"[bold]Project:[/] [cyan]{project.name}[/]  |  "
        f"[bold]Ecosystem:[/] [blue]{project.ecosystem}[/]  |  "
        f"[bold]Version:[/] {project.version}\n"
        f"[bold]Path:[/] {project.path}\n"
        f"[bold]Audited:[/] {project.audit_date or 'N/A'}  |  "

        f"[bold]Wildcards:[/] {len(table_wildcards.rows)}  |  "
        f"[bold]Vulnerabilities:[/] {len(table_vulnerabilities.rows)}  |  "
        f"[bold]Outdated:[/] {len(table_outdated.rows)}  |  "
        f"[bold]Deprecations:[/] {len(table_deprecations.rows)}  |  "
        f"[bold]Stale:[/] {len(table_stale.rows)}\n"
        f"[bold]Security Score:[/] [bold {score_color}]{score}/100[/]\n"
    )

    console.print(
        Panel(
            summary_text,
            title="[bold]🛡️  Promeia Audit Dashboard[/]",
            border_style="cyan",
            expand=False,
        )
    )

    if table_wildcards.rows:
        console.print(table_wildcards)
    if table_vulnerabilities.rows:
        console.print(table_vulnerabilities)
    if table_outdated.rows:
        console.print(table_outdated)
    if table_stale.rows:
        console.print(table_stale)
    if table_deprecations.rows:
        console.print(table_deprecations)
