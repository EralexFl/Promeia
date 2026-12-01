from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Sequence
from promeia.models.database import Dependency, Project
from promeia.ui.commons.functions import format_date
from promeia.core.commons.functions import _get_version

def generate_report(project: Project, dependencies: list[Dependency] | None = None) -> str:
    """Generate the JSON report."""

    deps: Sequence[Dependency] = dependencies if dependencies is not None else list(project.dependencies)
    
    deps_results: list[dict[str, Any]] = []
    vuln_results: list[dict[str, Any]] = []
    deprecated_results: list[dict[str, Any]] = []
    stale_results: list[dict[str, Any]] = []
    outdated_results: list[dict[str, Any]] = []
    wildcard_results: list[dict[str, Any]] = []

    for dep in deps:
        deps_results.append({
            "dependency": dep.name,
            "version": dep.resolved_version or dep.version_spec or "-",
            "dep_type": dep.dep_type if dep.dep_type is not None else "prod",
            "score": dep.security_score if dep.security_score is not None else 100,
        })
        if dep.has_vulnerabilities:
            for vul in dep.vulnerabilities:
                vuln_results.append({
                    "dependency": dep.name,
                    "severity": vul.severity.upper() if vul.severity else "UNKNOWN",
                    "osv_id": vul.osv_id or "-",
                    "version": dep.resolved_version or dep.version_spec or "-",
                    "fixed_version": vul.fixed_version or "No fix available",
                    "summary": (vul.summary or "-").replace("\r\n", " ").replace("\n", " ").replace("|", "\\|").strip()
                })
        
        if dep.is_deprecated:
            deprecated_results.append({
                "dependency": dep.name,
                "version": dep.resolved_version or dep.version_spec or "-",
                "latest_version": dep.latest_version if dep.latest_version else "-"
            })
        
        if dep.stale:
            stale_results.append({
                "dependency": dep.name,
                "version": dep.resolved_version or dep.version_spec or "-",
                "status": dep.stale.upper() or "-",
                "last_updated": format_date(dep.latest_update) if dep.latest_update else "-"
            })
        
        if dep.is_outdated:
            outdated_results.append({
                "dependency": dep.name,
                "current_version": dep.resolved_version or dep.version_spec or "-",
                "lag_days": dep.lag_days if dep.lag_days is not None else "-",
                "latest_version": dep.latest_version or "-"
            })
        
        if dep.version_spec in ("*", "latest"):
            wildcard_results.append({
                "dependency": dep.name,
                "version_spec": dep.version_spec or "-"
            })

    report = {
        "driver": {
            "name": "Promeia",
            "version": _get_version()
        },
        "project": {
            "name": project.name,
            "version": project.version or "0.0.0",
            "manifest_path": Path(project.manifest_path).as_posix(),
            "ecosystem": project.ecosystem,
        },
        "results": {
            "score": project.score if project.score is not None else 100,
            "dependencies": len(deps),
            "vulnerabilities": len(vuln_results),
            "deprecated": len(deprecated_results),
            "stale": len(stale_results),
            "outdated": len(outdated_results),
            "wildcard": len(wildcard_results),
        },
        "details": {
            "dependencies": deps_results,
            "vulnerabilities": vuln_results,
            "deprecated": deprecated_results,
            "stale": stale_results,
            "outdated": outdated_results,
            "wildcard": wildcard_results
        }
    }
    
    return json.dumps(report, indent=2, ensure_ascii=False)
