from __future__ import annotations
from pathlib import Path
from rich.console import Console
from promeia.core.auditor.repository import check_dependences
from promeia.core.auditor.scorer import calculate_project_score
from promeia.core.auditor.vulnerability import audit_vulnerabilities
from promeia.core.policy import evaluate_policy
from promeia.core.scanner import scan_project
from promeia.models.database import Dependency, Project
from promeia.models.policy import PolicyResult
from promeia.ui.dashboard import render_dashboard
from promeia.ui.reporterer import github
from promeia.ui.reporterer.exporter import FILE_FORMATS, export_report, resolve_formats


def _policy_options(kwargs: dict) -> dict:
    return {
        "fail_under": kwargs.get("fail_under"),
        "fail_on": kwargs.get("fail_on"),
        "fail_under_dependency": kwargs.get("fail_under_dependency"),
        "fail_on_deprecated": kwargs.get("fail_on_deprecated", False),
        "fail_on_stale": kwargs.get("fail_on_stale"),
        "fail_on_outdated_days": kwargs.get("fail_on_outdated_days"),
        "fail_on_wildcard": kwargs.get("fail_on_wildcard", False),
    }


def _audit_project(project: Project, dependencies: list[Dependency], thread: int | None, verbose: bool) -> None:
    check_dependences(
        dependencies,
        ecosystem=project.ecosystem,
        save=True,
        thread=thread,
        verbose=verbose,
    )
    audit_vulnerabilities(
        dependencies,
        ecosystem=project.ecosystem,
        save=True,
        verbose=verbose,
    )
    calculate_project_score(project, dependencies, save=True, verbose=verbose)


def _render_violations(result: PolicyResult, console: Console) -> None:
    if not result.violations:
        return
    console.print("[bold red]Policy violations:[/]")
    for violation in result.violations:
        console.print(
            f"  [red]•[/] [bold]{violation.project}[/] "
            f"({violation.kind}): {violation.detail}"
        )


def audit_command(path: Path, **kwargs) -> int:
    """Execute the dependency audit and return the process exit code."""
    verbose = kwargs.get("verbose", False)
    thread = kwargs.get("thread", None)
    output = kwargs.get("output")
    no_dashboard = kwargs.get("no_dashboard", False)
    console = Console()

    formats = resolve_formats(kwargs.get("formats", kwargs.get("format")))
    file_formats = [value for value in formats if value in FILE_FORMATS]
    if output is not None and not file_formats and "gh" not in formats:
        file_formats = ["md"]

    results = scan_project(path, verbose=verbose)
    if not results:
        github.emit_notice("No dependency manifests found")
        return 0

    for project, dependencies in results:
        _audit_project(project, dependencies, thread, verbose)

    policy = evaluate_policy(results, **_policy_options(kwargs))

    for project, dependencies in results:
        if not no_dashboard:
            render_dashboard(project, dependencies)
        if file_formats:
            export_report(
                project,
                dependencies,
                output=output,
                format=file_formats,
                verbose=verbose,
            )

    if "gh" in formats:
        for project, dependencies in results:
            github.publish(project, dependencies)
        github.write_outputs(results, exit_code=policy.exit_code)

    _render_violations(policy, console)

    return policy.exit_code
