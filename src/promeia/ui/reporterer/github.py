from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Sequence

from promeia.models.database import Dependency, Project
from promeia.ui.commons.functions import days_to_string
from promeia.ui.reporterer.md import generate_table

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "MODERATE": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}

WILDCARDS = ("*", "latest")
MAX_ANNOTATIONS_PER_LEVEL = 10

SUMMARY_FILE_ENV = "GITHUB_STEP_SUMMARY"
OUTPUT_FILE_ENV = "GITHUB_OUTPUT"
WORKSPACE_ENV = "GITHUB_WORKSPACE"
ACTIONS_ENV = "GITHUB_ACTIONS"


def is_github_actions() -> bool:
    """Return True when running inside a GitHub Actions workflow."""
    return os.environ.get(ACTIONS_ENV, "").strip().lower() == "true"


def _escape_data(value: Any) -> str:
    """Escape a value for the message part of a workflow command."""
    text = str(value)
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: Any) -> str:
    """Escape a value for the property part of a workflow command."""
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def _relative_path(project: Project) -> str:
    """Return the manifest or project path relative to the workspace, in POSIX form."""
    raw = getattr(project, "manifest_path", None) or getattr(project, "path", None) or "."
    path = Path(raw)
    workspace = os.environ.get(WORKSPACE_ENV)
    if workspace:
        try:
            path = path.resolve().relative_to(Path(workspace).resolve())
        except (ValueError, OSError):
            pass
    return str(path).replace("\\", "/")


def _status_alert(score: int) -> str:
    if score < 50:
        return "CAUTION"
    if score < 80:
        return "WARNING"
    return "NOTE"


def _normalize_severity(severity: str | None) -> str:
    value = (severity or "").strip().upper()
    if value == "MODERATE":
        return "MEDIUM"
    return value if value in SEVERITY_RANK else "UNKNOWN"


def _count_vulnerabilities(dependencies: Sequence[Dependency]) -> dict[str, int]:
    counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for dependency in dependencies:
        for vulnerability in dependency.vulnerabilities:
            counts["total"] += 1
            counts[_normalize_severity(vulnerability.severity).lower()] += 1
    return counts


def _project_metrics(project: Project, dependencies: Sequence[Dependency]) -> dict[str, int]:
    vulns = _count_vulnerabilities(dependencies)
    return {
        "dependencies": len(dependencies),
        "vulnerabilities": vulns["total"],
        "critical": vulns["critical"],
        "high": vulns["high"],
        "medium": vulns["medium"],
        "low": vulns["low"],
        "outdated": sum(1 for dep in dependencies if dep.is_outdated and dep.lag_days is not None),
        "stale": sum(1 for dep in dependencies if dep.stale),
        "deprecated": sum(1 for dep in dependencies if dep.is_deprecated),
        "wildcards": sum(1 for dep in dependencies if dep.version_spec in WILDCARDS),
        "score": project.score if project.score is not None else 100,
    }


def generate_report(project: Project, dependencies: list[Dependency] | None = None) -> str:
    """Render the GitHub Step Summary section for a single project."""
    deps = dependencies if dependencies is not None else list(project.dependencies)
    metrics = _project_metrics(project, deps)

    lines: list[str] = [
        f"## {project.name}",
        "",
        f"> [!{_status_alert(metrics['score'])}]",
        f"> Security score: **{metrics['score']}/100** — {len(deps)} dependencies audited.",
        "",
        "| Metric | Total |",
        "| --- | --- |",
        f"| Dependencies | {metrics['dependencies']} |",
        f"| Vulnerabilities | {metrics['vulnerabilities']} |",
        f"| Outdated | {metrics['outdated']} |",
        f"| Stale / Abandoned | {metrics['stale']} |",
        f"| Deprecated | {metrics['deprecated']} |",
        f"| Wildcards | {metrics['wildcards']} |",
        "",
    ]

    vulnerability_rows: list[list[str]] = []
    outdated_rows: list[list[str]] = []
    stale_rows: list[list[str]] = []
    deprecated_rows: list[list[str]] = []
    wildcard_rows: list[list[str]] = []

    for dependency in deps:
        for vulnerability in dependency.vulnerabilities:
            osv_id = vulnerability.osv_id or "-"
            if osv_id != "-":
                osv_id = f"[{osv_id}](https://osv.dev/vulnerability/{osv_id})"
            vulnerability_rows.append([
                dependency.name,
                _normalize_severity(vulnerability.severity),
                osv_id,
                vulnerability.fixed_version or "No fix available",
                (vulnerability.summary or "-").replace("\n", " ")[:80],
            ])

        if dependency.is_outdated and dependency.lag_days is not None:
            outdated_rows.append([
                dependency.name,
                dependency.resolved_version or "-",
                days_to_string(dependency.lag_days),
                dependency.latest_version or "-",
            ])

        if dependency.stale:
            stale_rows.append([
                dependency.name,
                dependency.stale.upper(),
                days_to_string(dependency.last_release_days or dependency.installed_age_days or 0),
            ])

        if dependency.is_deprecated:
            deprecated_rows.append([dependency.name, dependency.dep_type or "prod"])

        if dependency.version_spec in WILDCARDS:
            wildcard_rows.append([dependency.name, dependency.version_spec])

    sections = [
        ("Vulnerabilities", ["Package", "Severity", "Advisory", "Fixed in", "Summary"], vulnerability_rows),
        ("Outdated", ["Package", "Current", "Lag", "Latest"], outdated_rows),
        ("Stale & Abandoned", ["Package", "Status", "Inactivity"], stale_rows),
        ("Deprecated", ["Package", "Type"], deprecated_rows),
        ("Wildcards", ["Package", "Spec"], wildcard_rows),
    ]

    for title, columns, rows in sections:
        if not rows:
            continue
        lines.extend([
            "<details>",
            f"<summary>{title} ({len(rows)})</summary>",
            "",
            generate_table(title, columns, rows).strip(),
            "",
            "</details>",
            "",
        ])

    return "\n".join(lines).rstrip() + "\n"


def write_step_summary(markdown: str) -> None:
    """Append Markdown to the GitHub Step Summary file when available."""
    summary_path = os.environ.get(SUMMARY_FILE_ENV)
    if not summary_path:
        return

    path = Path(summary_path)
    is_new = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8") as handle:
        if is_new:
            handle.write("# Promeia Dependency Audit\n\n")
        handle.write(markdown)
        if not markdown.endswith("\n"):
            handle.write("\n")


def _annotation(level: str, project: Project, title: str, message: str) -> str:
    properties = f"file={_escape_property(_relative_path(project))},line=1,title={_escape_property(title)}"
    return f"::{level} {properties}::{_escape_data(message)}"


def emit_annotations(project: Project, dependencies: Sequence[Dependency]) -> None:
    """Emit GitHub workflow annotations, capped per level as GitHub requires."""
    errors: list[str] = []
    warnings: list[str] = []

    for dependency in dependencies:
        for vulnerability in dependency.vulnerabilities:
            severity = _normalize_severity(vulnerability.severity)
            if severity == "UNKNOWN":
                continue
            message = vulnerability.summary or "Known security advisory."
            fixed = f" Fixed in {vulnerability.fixed_version}." if vulnerability.fixed_version else ""
            line = _annotation(
                "error" if severity in ("CRITICAL", "HIGH") else "warning",
                project,
                f"{severity} · {dependency.name}",
                f"{vulnerability.osv_id or 'advisory'}: {message}{fixed}",
            )
            (errors if severity in ("CRITICAL", "HIGH") else warnings).append(line)

        if dependency.is_outdated and dependency.lag_days is not None:
            warnings.append(_annotation(
                "warning",
                project,
                f"Outdated · {dependency.name}",
                f"Latest {dependency.latest_version or 'unknown'} "
                f"(behind {days_to_string(dependency.lag_days)}).",
            ))

        if dependency.stale:
            warnings.append(_annotation(
                "warning",
                project,
                f"{dependency.stale.upper()} · {dependency.name}",
                "Package has had no recent releases.",
            ))

        if dependency.is_deprecated:
            warnings.append(_annotation(
                "warning",
                project,
                f"Deprecated · {dependency.name}",
                "Package is deprecated or inactive upstream.",
            ))

        if dependency.version_spec in WILDCARDS:
            warnings.append(_annotation(
                "warning",
                project,
                f"Unpinned · {dependency.name}",
                f"Version specifier '{dependency.version_spec}' is not pinned.",
            ))

    for line in errors[:MAX_ANNOTATIONS_PER_LEVEL]:
        print(line)
    for line in warnings[:MAX_ANNOTATIONS_PER_LEVEL]:
        print(line)


def write_outputs(results: list[tuple[Project, list[Dependency]]], exit_code: int = 0) -> dict[str, int | str]:
    """Write aggregate results to ``$GITHUB_OUTPUT`` and return them."""
    totals: dict[str, int] = {
        "dependencies": 0,
        "vulnerabilities": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "outdated": 0,
        "stale": 0,
        "deprecated": 0,
        "wildcards": 0,
    }
    scores: list[int] = []

    for project, dependencies in results:
        metrics = _project_metrics(project, dependencies)
        scores.append(metrics["score"])
        for key in totals:
            totals[key] += metrics[key]

    outputs: dict[str, int | str] = {
        "score": min(scores) if scores else 0,
        "projects": len(results),
        **totals,
        "gate": "fail" if exit_code else "pass",
    }

    output_path = os.environ.get(OUTPUT_FILE_ENV)
    if output_path:
        with Path(output_path).open("a", encoding="utf-8") as handle:
            for key, value in outputs.items():
                handle.write(f"{key}={value}\n")

    return outputs


def publish(project: Project, dependencies: list[Dependency] | None = None) -> None:
    """Publish a project report as a Step Summary plus annotations.

    Outside GitHub Actions this falls back to printing Markdown on stdout and a
    notice on stderr, so ``-f gh`` never fails locally.
    """
    deps = dependencies if dependencies is not None else list(project.dependencies)
    report = generate_report(project, deps)

    if not is_github_actions():
        print(report)
        print(
            "promeia: not running in GitHub Actions; printed the report to stdout instead.",
            file=sys.stderr,
        )
        return

    write_step_summary(report)
    emit_annotations(project, deps)


def emit_notice(message: str) -> None:
    """Emit a GitHub notice when running inside Actions (no-op otherwise)."""
    if is_github_actions():
        print(f"::notice::{_escape_data(message)}")
