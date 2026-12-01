from __future__ import annotations
from pathlib import Path
from promeia.core.scanner import scan_project
from promeia.core.auditor.repository import check_dependences
from promeia.core.auditor.vulnerability import audit_vulnerabilities
from promeia.core.auditor.scorer import calculate_project_score
from promeia.ui.dashboard import render_dashboard
from promeia.ui.reporterer.exporter import export_report


def audit_command(path: Path, **kwargs) -> None:
    """Execute dependency audit on target directory."""
    verbose = kwargs.get("verbose", False)
    thread = kwargs.get("thread", None)

    results = scan_project(path, verbose=verbose)
    if not results:
        return

    for project, dependencies in results:
        check_dependences(dependencies, ecosystem=project.ecosystem, save=True, thread=thread, verbose=verbose)
        audit_vulnerabilities(dependencies, ecosystem=project.ecosystem, save=True, verbose=verbose)
        calculate_project_score(project, dependencies, save=True, verbose=verbose)
        render_dashboard(project, dependencies)

        if kwargs.get("format") or kwargs.get("output"):
            export_report(project, dependencies, output=kwargs.get("output"), format=kwargs.get("format"), verbose=verbose)
