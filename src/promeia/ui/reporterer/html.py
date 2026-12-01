from __future__ import annotations
from datetime import datetime
from pathlib import Path
import html
from promeia.core.commons.functions import _get_version
from promeia.models.database import Project, Dependency
from promeia.ui.commons.functions import days_to_string, format_date


def get_styles() -> str:
    css_path = Path(__file__).parent / "styles.css"
    if css_path.exists():
        return css_path.read_text(encoding="utf-8")
    return ""


def get_badge(score: int) -> str:
    """Return the badge class based on the score."""
    if score >= 80:
        return "<span class='badge pass'>PASS</span>"
    elif score >= 50:
        return "<span class='badge warn'>WARNING</span>"
    return "<span class='badge critical'>ACTION REQUIRED</span>"


def render_table(headers: list[str], rows: list[list[str]]) -> str:
    """Render an HTML table from headers and row cells."""
    if not rows:
        return "<p class='empty-state'>✔ No issues found.</p>"

    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    tr = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table>"


def generate_report(project: Project, dependencies: list[Dependency] | None = None) -> str:
    """Generate a comprehensive security audit report in HTML."""
    deps = dependencies if dependencies is not None else list(project.dependencies)
    score = project.score if project.score is not None else 100
    promeia_version = _get_version()

    vuln_count = 0
    vuln_rows: list[list[str]] = []
    outdated_rows: list[list[str]] = []
    stale_rows: list[list[str]] = []
    deprecated_rows: list[list[str]] = []
    wildcard_rows: list[list[str]] = []
    inventory_rows: list[list[str]] = []
    vuln_details: list[dict[str, str]] = []

    for dep in deps:
        score_val = dep.security_score if dep.security_score is not None else 100
        score_class = "pass" if score_val >= 80 else ("warn" if score_val >= 50 else "critical")
        score_cell = f"<span class='badge {score_class}'>{score_val}/100</span>"

        inventory_rows.append([
            html.escape(dep.name),
            html.escape((dep.dep_type or "prod").upper()),
            html.escape(dep.version_spec or "-"),
            html.escape(dep.resolved_version or "-"),
            score_cell,
        ])

        if dep.has_vulnerabilities:
            for vul in dep.vulnerabilities:
                vuln_count += 1
                clean_summary = (vul.summary or "-").replace("\r\n", " ").replace("\n", " ").strip()
                sev = (vul.severity or "UNKNOWN").upper()
                sev_class = "critical" if sev in ("CRITICAL", "HIGH") else ("warn" if sev in ("MEDIUM", "MODERATE") else "pass")
                sev_badge = f"<span class='badge {sev_class}'>{html.escape(sev)}</span>"

                osv_link = (
                    f"<a href='https://osv.dev/vulnerability/{html.escape(vul.osv_id)}' target='_blank' rel='noopener'>{html.escape(vul.osv_id)}</a>"
                    if vul.osv_id else "-"
                )

                vuln_rows.append([
                    html.escape(dep.name),
                    sev_badge,
                    osv_link,
                    html.escape(dep.resolved_version or dep.version_spec or "-"),
                    html.escape(vul.fixed_version or "No fix available"),
                    html.escape(clean_summary[:100] + ("..." if len(clean_summary) > 100 else "")),
                ])
                vuln_details.append({
                    "dep_name": dep.name,
                    "vulnerability": vul.osv_id or "-",
                    "summary": clean_summary,
                    "details": vul.details or "-",
                    "fixed_version": vul.fixed_version or "No fix available",
                    "severity": sev,
                    "osv_id": vul.osv_id or "-",
                })

        if dep.is_outdated and dep.lag_days:
            outdated_rows.append([
                html.escape(dep.name),
                html.escape((dep.dep_type or "prod").upper()),
                html.escape(dep.resolved_version or "-"),
                days_to_string(dep.lag_days),
                html.escape(dep.latest_version or "-"),
            ])

        if dep.stale:
            stale_badge = f"<span class='badge warn'>{html.escape(dep.stale.upper())}</span>"
            stale_rows.append([
                html.escape(dep.name),
                html.escape((dep.dep_type or "prod").upper()),
                stale_badge,
                format_date(dep.latest_update),
                days_to_string(dep.last_release_days or dep.installed_age_days or 0),
            ])

        if dep.is_deprecated:
            deprecated_rows.append([
                html.escape(dep.name),
                html.escape((dep.dep_type or "prod").upper()),
                "<span class='badge critical'>DEPRECATED</span>",
            ])

        if dep.version_spec in ("*", "latest"):
            target_ver = dep.resolved_version or dep.latest_version or "latest"
            wildcard_rows.append([
                html.escape(dep.name),
                html.escape((dep.dep_type or "prod").upper()),
                f"<code>{html.escape(dep.version_spec)}</code>",
                f"<code>^{html.escape(target_ver)}</code>",
            ])

    audit_date = format_date(project.create_at) if hasattr(project, "create_at") else datetime.now().strftime("%m/%d/%Y")

    report = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - {html.escape(project.name)}</title>
    <style>
{get_styles()}
    </style>
</head>
<body>
    <header class="audit-header">
        <div class="tool-attribution">
            🛡️ Audited with <strong>Promeia</strong> (v{html.escape(promeia_version)})
        </div>
        <h1>Security Audit: {html.escape(project.name)} {get_badge(score)}</h1>
        <p class="meta">
            <strong>Version:</strong> {html.escape(project.version or "0.0.0")} &bull;
            <strong>Ecosystem:</strong> {html.escape(project.ecosystem or "pypi")} &bull;
            <strong>Audit Date:</strong> {audit_date} &bull;
            <strong>Target Path:</strong> <code>{html.escape(project.path or ".")}</code>
        </p>
    </header>

    <div class="summary-cards">
        <div class="card">
            <span class="card-value">{len(deps)}</span>
            <span class="card-label">Audited Dependencies</span>
        </div>
        <div class="card {'danger' if vuln_count > 0 else ''}">
            <span class="card-value">{vuln_count}</span>
            <span class="card-label">Vulnerabilities (OSV)</span>
        </div>
        <div class="card {'warning' if len(outdated_rows) > 0 else ''}">
            <span class="card-value">{len(outdated_rows)}</span>
            <span class="card-label">Outdated</span>
        </div>
        <div class="card {'warning' if len(stale_rows) > 0 else ''}">
            <span class="card-value">{len(stale_rows)}</span>
            <span class="card-label">Stale / Abandoned</span>
        </div>
        <div class="card {'danger' if len(deprecated_rows) > 0 else ''}">
            <span class="card-value">{len(deprecated_rows)}</span>
            <span class="card-label">Deprecated</span>
        </div>
        <div class="card {'warning' if len(wildcard_rows) > 0 else ''}">
            <span class="card-value">{len(wildcard_rows)}</span>
            <span class="card-label">Wildcards</span>
        </div>
    </div>

    <section>
        <h2>Security Vulnerabilities ({vuln_count})</h2>
        {render_table(["Dependency", "Severity", "Advisory (OSV)", "Resolved Version", "Fixed Version", "Summary"], vuln_rows)}
    </section>

    <section>
        <h2>Outdated Dependencies ({len(outdated_rows)})</h2>
        {render_table(["Dependency", "Type", "Resolved Version", "Release Lag", "Latest Version"], outdated_rows)}
    </section>

    <section>
        <h2>Stale & Abandoned Dependencies ({len(stale_rows)})</h2>
        {render_table(["Dependency", "Type", "Stale Status", "Last Release", "Inactivity"], stale_rows)}
    </section>

    <section>
        <h2>Deprecated Dependencies ({len(deprecated_rows)})</h2>
        {render_table(["Dependency", "Type", "Status"], deprecated_rows)}
    </section>

    <section>
        <h2>Unpinned & Wildcard Specifications ({len(wildcard_rows)})</h2>
        {render_table(["Dependency", "Type", "Declared Spec", "Recommended Constraint"], wildcard_rows)}
    </section>

    <section>
        <h2>Audited Dependency Inventory ({len(inventory_rows)})</h2>
        {render_table(["Dependency", "Type", "Declared Spec", "Resolved Version", "Score"], inventory_rows)}
    </section>

    <footer class="audit-footer">
        <p>This software composition analysis and security audit was performed automatically by <strong>Promeia</strong> (v{html.escape(promeia_version)}).</p>
        <p class="sources">
            Vulnerability intelligence aggregated from <strong>Google OSV</strong> database. Package metadata sourced from official registries.
        </p>
        <p class="disclaimer">
            Audit snapshot generated on {audit_date}. Intended for technical due diligence, vulnerability management, and security compliance.
        </p>
    </footer>
</body>
</html>"""

    return report
