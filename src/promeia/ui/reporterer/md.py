from __future__ import annotations
from datetime import datetime
from promeia.models.database import Project, Dependency
from promeia.ui.commons.functions import days_to_string, format_date

def _get_status_badge(score: int) -> str:
    """Return executive risk status based on project score."""
    if score >= 80:
        return "🟢 **PASS** (Low Risk)"
    if score >= 50:
        return "🟡 **WARNING** (Medium Risk)"
    return "🔴 **ACTION REQUIRED** (High / Critical Risk)"


def generate_table(title: str, columns: list[str], rows: list[list[str]]) -> str:
    """Generate a formatted Markdown table."""
    if not rows:
        return ""
    table = f"## {title}\n\n"
    table += "| " + " | ".join(columns) + " |\n"
    table += "| " + " | ".join(["---"] * len(columns)) + " |\n"
    for row in rows:
        table += "| " + " | ".join(row) + " |\n"
    return table


def generate_report(project: Project, dependencies: list[Dependency] | None = None) -> str:
    """Generate a comprehensive security audit report in Markdown."""
    deps = dependencies if dependencies is not None else list(project.dependencies)
    score = project.score if project.score is not None else 100

    vuln_rows: list[list[str]] = []
    outdated_rows: list[list[str]] = []
    stale_rows: list[list[str]] = []
    deprecated_rows: list[list[str]] = []
    wildcard_rows: list[list[str]] = []
    inventory_rows: list[list[str]] = []
    vuln_details: list[dict[str, str]] = []

    vuln_count = 0
    for dep in deps:
        inventory_rows.append([
            dep.name,
            dep.dep_type or "prod",
            dep.version_spec or "-",
            dep.resolved_version or "-",
            f"{dep.security_score if dep.security_score is not None else 100}/100",
        ])

        if dep.has_vulnerabilities:
            for vul in dep.vulnerabilities:
                vuln_count += 1
                clean_summary = (vul.summary or "-").replace("\r\n", " ").replace("\n", " ").replace("|", "\\|").strip()
                vuln_rows.append([
                    dep.name,
                    f"**{vul.severity.upper()}**" if vul.severity else "UNKNOWN",
                    vul.osv_id or "-",
                    dep.resolved_version or dep.version_spec or "-",
                    vul.fixed_version or "No fix available",
                    clean_summary[:80] + ("..." if clean_summary and len(clean_summary) > 80 else ""),
                ])
                vuln_details.append({
                    "dep_name": dep.name,
                    "vulnerability": vul.osv_id or "-",
                    "summary": clean_summary,
                    "details": vul.details or "-",
                    "fixed_version": vul.fixed_version or "No fix available",
                    "severity": vul.severity or "UNKNOWN",
                    "osv_id": vul.osv_id or "-",
                })

        if dep.is_outdated and dep.lag_days:
            outdated_rows.append([
                dep.name,
                dep.dep_type or "prod",
                dep.resolved_version or "-",
                days_to_string(dep.lag_days),
                dep.latest_version or "-",
            ])

        if dep.stale:
            stale_rows.append([
                dep.name,
                dep.dep_type or "prod",
                f"**{dep.stale.upper()}**",
                format_date(dep.latest_update),
                days_to_string(dep.last_release_days or dep.installed_age_days or 0),
            ])

        if dep.is_deprecated:
            deprecated_rows.append([dep.name, dep.dep_type or "prod", "🔴 **DEPRECATED**"])

        if dep.version_spec in ("*", "latest"):
            target_ver = dep.resolved_version or dep.latest_version or "latest"
            wildcard_rows.append([dep.name, dep.dep_type or "prod", dep.version_spec, f"^{target_ver}"])

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 1. Header & Executive Summary
    report: list[str] = [
        f"# Security & Dependency Audit Report: {project.name}",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Project:** `{project.name}` (v{project.version})",
        f"- **Target Path:** `{project.path}`",
        f"- **Ecosystem:** `{project.ecosystem}`",
        f"- **Audit Date:** {format_date(project.create_at)}",
        f"- **Overall Security Posture:** {score}/100 — {_get_status_badge(score)}",
        "",
        "### Key Metrics",
        "",
        "| Metric | Total | Status |",
        "| --- | --- | --- |",
        f"| Audited Dependencies | {len(deps)} | Scanned |",
        f"| Vulnerabilities (OSV) | {vuln_count} | {'🔴 Action Required' if vuln_count else '🟢 Clean'} |",
        f"| Deprecated Packages | {len(deprecated_rows)} | {'🔴 Migration Required' if deprecated_rows else '🟢 Clean'} |",
        f"| Stale / Abandoned Packages | {len(stale_rows)} | {'🟡 Review' if stale_rows else '🟢 Active'} |",
        f"| Outdated Dependencies | {len(outdated_rows)} | {'🟡 Maintenance' if outdated_rows else '🟢 Up to date'} |",
        f"| Unpinned / Wildcards | {len(wildcard_rows)} | {'⚠️ Review Spec' if wildcard_rows else '🟢 Pinned'} |",
    ]

    # 2. Remediation Recommendations
    report.extend([
        "",
        "## 2. Recommended Action Plan",
        "",
    ])
    if vuln_rows:
        report.append("1. **[P0 - Immediate]** Patch packages with known vulnerabilities to their fixed versions.")
    if deprecated_rows or stale_rows:
        report.append("2. **[P1 - High]** Replace deprecated or abandoned dependencies to avoid supply-chain & maintainability risks.")
    if wildcard_rows:
        report.append("3. **[P2 - Medium]** Pin wildcard version specifiers (`*`, `latest`) to explicit version constraints.")
    if outdated_rows:
        report.append("4. **[P3 - Low]** Schedule updates for dependencies with high release lag.")
    if not (vuln_rows or deprecated_rows or stale_rows or wildcard_rows or outdated_rows):
        report.append("🟢 All dependencies are compliant. No immediate actions required.")

    # 3. Findings Sections
    if vuln_rows:
        report.append("")
        report.append(generate_table(
            "3. Security Vulnerabilities (OSV)",
            ["Package", "Severity", "OSV ID", "Current", "Patched Version", "Summary"],
            vuln_rows
        ).strip())
        if vuln_details:
            report.extend([
                "",
                "<details>",
                f"<summary>📋 Click to view extended technical details ({len(vuln_details)})</summary>",                                                                                                                            
                "",
	        ])
            for item in vuln_details: 
                report.extend([
                f"### {item['osv_id']} — `{item['dep_name']}` (**{item['severity']}**)",
                f"- **Patched Version:** {item['fixed_version']}",
                f"- **Summary:** {item['summary']}",
                    "",
                    "**Technical Details:**",
                    "",
                    item["details"],
                    "", 
                    "---",
                ]) 
            report.append("</details>")

    if deprecated_rows:
        report.append("")
        report.append(generate_table(
            "4. Deprecated Dependencies",
            ["Package", "Type", "Status"],
            deprecated_rows
        ).strip())

    if stale_rows:
        report.append("")
        report.append(generate_table(
            "5. Stale & Abandoned Dependencies",
            ["Package", "Type", "Status", "Latest Release Date", "Inactivity Period"],
            stale_rows
        ).strip())

    if outdated_rows:
        report.append("")
        report.append(generate_table(
            "6. Outdated Dependencies (Release Lag)",
            ["Package", "Type", "Current Version", "Lag", "Latest Version"],
            outdated_rows
        ).strip())

    if wildcard_rows:
        report.append("")
        report.append(generate_table(
            "7. Wildcard & Unpinned Specifiers",
            ["Package", "Type", "Current Spec", "Recommended Spec"],
            wildcard_rows
        ).strip())

    # 4. Inventory (Collapsible details)
    report.extend([
        "",
        "## 8. Complete Dependency Inventory",
        "",
        "<details>",
        f"<summary>Click to view all {len(deps)} audited dependencies</summary>",
        "",
    ])
    report.append("| Package | Type | Spec | Resolved | Security Score |")
    report.append("| --- | --- | --- | --- | --- |")
    for row in inventory_rows:
        report.append(f"| {' | '.join(row)} |")
    report.extend(["", "</details>", ""])

    return "\n".join(report)
