from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Sequence
from promeia.models.database import Dependency, Project
from promeia.ui.commons.functions import days_to_string
from promeia.core.commons.functions import _get_version

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_MAPPING: dict[str, dict[str, str]] = {
    "CRITICAL": {"level": "error", "security_severity": "9.5", "problem_severity": "error"},
    "HIGH":     {"level": "error", "security_severity": "8.0", "problem_severity": "error"},
    "MEDIUM":   {"level": "warning", "security_severity": "5.5", "problem_severity": "warning"},
    "LOW":      {"level": "note", "security_severity": "2.5", "problem_severity": "recommendation"},
    "UNKNOWN":  {"level": "warning", "security_severity": "5.0", "problem_severity": "warning"},
}

STALE_RULES: dict[str, dict[str, Any]] = {
    "ABANDONED": {
        "id": "PROM-STALE-ABANDONED",
        "name": "AbandonedDependency",
        "level": "warning",
        "problem_severity": "warning",
        "security_severity": "5.0",
        "threshold": "3 years",
        "shortDescription": "Package appears abandoned (no release in over 3 years)",
        "fullDescription": (
            "The package has not had any release in over 3 years (1095 days). "
            "Abandoned packages represent supply-chain risk as security flaws and bugs "
            "are unlikely to be resolved by maintainers."
        ),
        "tags": ["maintenance", "supply-chain", "quality", "abandoned"],
    },
    "STALE": {
        "id": "PROM-STALE-LOW-ACTIVITY",
        "name": "StaleDependency",
        "level": "note",
        "problem_severity": "recommendation",
        "security_severity": "3.0",
        "threshold": "2 years",
        "shortDescription": "Package has low maintenance activity (no release in over 2 years)",
        "fullDescription": (
            "The package has not had any release in over 2 years (730 days). "
            "Low maintenance activity indicates potential technical debt and unaddressed issues."
        ),
        "tags": ["maintenance", "supply-chain", "quality", "stale"],
    },
}

def generate_report(project: Project, dependencies: list[Dependency] | None = None) -> str:
    """Generate the SARIF report."""

    deps: Sequence[Dependency] = dependencies if dependencies is not None else list(project.dependencies)
    rules: list[dict[str, Any]] = []
    rule_id_to_index: dict[str, int] = {}
    
    vuln_results: list[dict[str, Any]] = []
    deprecated_results: list[dict[str, Any]] = []
    stale_results: list[dict[str, Any]] = []
    outdated_results: list[dict[str, Any]] = []
    wildcard_results: list[dict[str, Any]] = []

    manifest_uri = Path(project.manifest_path).as_posix() if project.manifest_path else "manifest"
    ecosystem = (getattr(project, "ecosystem", "pypi") or "pypi").lower()
    deprecated_rule_id = "PROM-DEPRECATED-DEPENDENCY"
    outdated_rule_id = "PROM-OUTDATED-DEPENDENCY"
    wildcard_rule_id = "PROM-WILDCARD-SPECIFIER"

    for dep in deps:
        # 1. Process security vulnerabilities
        if dep.vulnerabilities:
            for vuln in dep.vulnerabilities:
                rule_id = vuln.osv_id or f"VULN-{dep.name}"
                sev = SEVERITY_MAPPING.get((vuln.severity or "").upper(), SEVERITY_MAPPING["UNKNOWN"])
                patch_label = vuln.fixed_version if vuln.fixed_version else "No patch available"
                patch_msg = f"Fixed in {vuln.fixed_version}." if vuln.fixed_version else "No patch available."

                # Create rule for vulnerability
                if rule_id not in rule_id_to_index:
                    rule_index = len(rules)
                    rule_id_to_index[rule_id] = rule_index
                    rules.append({
                        "id": rule_id,
                        "name": f"DependencyVulnerability_{rule_id.replace('-', '_')}",
                        "shortDescription": {"text": f"Vulnerability in {dep.name}: {vuln.summary or rule_id}"},
                        "fullDescription": {"text": vuln.details or vuln.summary or f"Advisory {rule_id}"},
                        "help": {
                            "text": f"Package: {dep.name}@{dep.resolved_version or dep.version_spec}\nFixed Version: {patch_label}\nRemediation: {patch_msg}",
                            "markdown": f"### {rule_id}\n- **Package:** `{dep.name}`\n- **Fixed Version:** `{patch_label}`\n\n**Remediation:** {patch_msg}\n"
                        },
                        "helpUri": f"https://osv.dev/vulnerability/{rule_id}",
                        "properties": {
                            "tags": ["security", "vulnerability", "dependency", ecosystem],
                            "problem.severity": sev["problem_severity"],
                            "security-severity": sev["security_severity"],
                        },
                        "defaultConfiguration": {"level": sev["level"]},
                    })
                else:
                    rule_index = rule_id_to_index[rule_id]

                # Create result for vulnerability
                vuln_results.append({
                    "ruleId": rule_id,
                    "ruleIndex": rule_index,
                    "level": sev["level"],
                    "message": {
                        "text": f"Vulnerability in '{dep.name}' ({dep.resolved_version or dep.version_spec}): {vuln.severity or 'UNKNOWN'} ({rule_id}). {patch_msg}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": manifest_uri,
                                    "uriBaseId": "%SRCROOT%"
                                },
                                "region": {"startLine": 1, "startColumn": 1}
                            }
                        }
                    ],
                    "properties": {
                        "dependency": {
                            "name": dep.name,
                            "version": dep.resolved_version or dep.version_spec,
                            "fixedVersion": vuln.fixed_version,
                        }
                    }
                })

        # 2. Process deprecated dependencies
        if dep.is_deprecated:
            if deprecated_rule_id not in rule_id_to_index:
                rule_index = len(rules)
                rule_id_to_index[deprecated_rule_id] = rule_index
                rules.append({
                    "id": deprecated_rule_id,
                    "name": "DeprecatedDependency",
                    "shortDescription": {"text": "Package has been marked as deprecated or inactive by maintainers"},
                    "fullDescription": {
                        "text": (
                            "The installed package has been deprecated upstream. "
                            "Deprecated packages no longer receive bug fixes, security patches, "
                            "or compatibility updates, creating immediate supply-chain risks."
                        )
                    },
                    "help": {
                        "text": "Package is deprecated. Remediation: Migrate to an actively maintained alternative.",
                        "markdown": (
                            f"### {deprecated_rule_id}: Deprecated Package\n\n"
                            "This package has been officially deprecated or marked as inactive upstream.\n\n"
                            "**Remediation:** Review package documentation for migration paths or replace with an actively maintained alternative.\n"
                        ),
                    },
                    "properties": {
                        "tags": ["maintenance", "deprecation", "supply-chain", ecosystem],
                        "problem.severity": "warning",
                        "security-severity": "6.0",
                    },
                    "defaultConfiguration": {"level": "warning"},
                })
            else:
                rule_index = rule_id_to_index[deprecated_rule_id]

            deprecated_results.append({
                "ruleId": deprecated_rule_id,
                "ruleIndex": rule_index,
                "level": "warning",
                "message": {
                    "text": (
                        f"Deprecated dependency '{dep.name}' ({dep.resolved_version or dep.version_spec}): "
                        f"Package has been marked as deprecated or inactive upstream. Migrate to an active alternative."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": manifest_uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {"startLine": 1, "startColumn": 1}
                        }
                    }
                ],
                "properties": {
                    "dependency": {
                        "name": dep.name,
                        "version": dep.resolved_version or dep.version_spec,
                        "isDeprecated": True,
                    }
                }
            })

        # 3. Process stale and abandoned dependencies
        stale_key = str(dep.stale).upper() if dep.stale else None
        if stale_key and stale_key in STALE_RULES:
            rule_def = STALE_RULES[stale_key]
            rule_id = rule_def["id"]

            if rule_id not in rule_id_to_index:
                rule_index = len(rules)
                rule_id_to_index[rule_id] = rule_index
                rules.append({
                    "id": rule_id,
                    "name": rule_def["name"],
                    "shortDescription": {"text": rule_def["shortDescription"]},
                    "fullDescription": {"text": rule_def["fullDescription"]},
                    "help": {
                        "text": f"{rule_def['shortDescription']}\nRemediation: Evaluate migrating to an actively maintained alternative.",
                        "markdown": (
                            f"### {rule_id}: {rule_def['name']}\n\n"
                            f"{rule_def['fullDescription']}\n\n"
                            f"**Remediation:** Evaluate migrating to an actively maintained package or fork.\n"
                        ),
                    },
                    "properties": {
                        "tags": rule_def["tags"] + [ecosystem],
                        "problem.severity": rule_def["problem_severity"],
                        "security-severity": rule_def["security_severity"],
                    },
                    "defaultConfiguration": {"level": rule_def["level"]},
                })
            else:
                rule_index = rule_id_to_index[rule_id]

            days_str = days_to_string(dep.last_release_days or 0)
            date_info = f" (last release: {dep.latest_update[:10]})" if dep.latest_update else ""
            stale_label = "Abandoned dependency" if stale_key == "ABANDONED" else "Stale dependency"
            threshold_info = f"Exceeds {rule_def['threshold']} threshold."
            stale_results.append({
                "ruleId": rule_id,
                "ruleIndex": rule_index,
                "level": rule_def["level"],
                "message": {
                    "text": (
                        f"{stale_label} '{dep.name}' ({dep.resolved_version or dep.version_spec}): "
                        f"Unupdated for {days_str}{date_info}. {threshold_info} Consider evaluating an actively maintained alternative."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": manifest_uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {"startLine": 1, "startColumn": 1}
                        }
                    }
                ],
                "properties": {
                    "dependency": {
                        "name": dep.name,
                        "version": dep.resolved_version or dep.version_spec,
                        "status": stale_key,
                        "unupdatedTime": days_str,
                        "threshold": rule_def["threshold"],
                        "lastReleaseDays": dep.last_release_days,
                        "latestUpdate": dep.latest_update,
                    }
                }
            })

        # 3. Process outdated dependencies
        if dep.is_outdated and dep.latest_version and dep.lag_days:
            if outdated_rule_id not in rule_id_to_index:
                rule_index = len(rules)
                rule_id_to_index[outdated_rule_id] = rule_index
                rules.append({
                    "id": outdated_rule_id,
                    "name": "OutdatedDependency",
                    "shortDescription": {"text": "Dependency version is behind the latest upstream release"},
                    "fullDescription": {
                        "text": (
                            "The installed dependency version is behind the latest release in the package registry. "
                            "Outdated dependencies increase exposure to known defects, performance regressions, "
                            "and future upgrade friction."
                        )
                    },
                    "help": {
                        "text": "Upgrade to the latest available release.",
                        "markdown": (
                            f"### {outdated_rule_id}: Outdated Dependency\n\n"
                            "The installed dependency is behind the latest version available in the upstream repository.\n\n"
                            "**Remediation:** Review release changelogs and upgrade to the latest stable release.\n"
                        ),
                    },
                    "properties": {
                        "tags": ["maintenance", "outdated", "technical-debt", ecosystem],
                        "problem.severity": "warning",
                        "security-severity": "3.0",
                    },
                    "defaultConfiguration": {"level": "note"},
                })
            else:
                rule_index = rule_id_to_index[outdated_rule_id]

            level = "warning" if dep.lag_days > 365 else "note"
            lag_str = days_to_string(dep.lag_days)
            outdated_results.append({
                "ruleId": outdated_rule_id,
                "ruleIndex": rule_index,
                "level": level,
                "message": {
                    "text": (
                        f"Outdated dependency '{dep.name}' ({dep.resolved_version or dep.version_spec}): "
                        f"Latest version is {dep.latest_version} (behind by {lag_str}). Upgrade to {dep.latest_version}."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": manifest_uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {"startLine": 1, "startColumn": 1}
                        }
                    }
                ],
                "properties": {
                    "dependency": {
                        "name": dep.name,
                        "version": dep.resolved_version or dep.version_spec,
                        "latestVersion": dep.latest_version,
                        "lagDays": dep.lag_days,
                    }
                }
            })

        # 5. Process wildcard and unpinned dependencies
        if dep.version_spec in ("*", "latest"):
            if wildcard_rule_id not in rule_id_to_index:
                rule_index = len(rules)
                rule_id_to_index[wildcard_rule_id] = rule_index
                rules.append({
                    "id": wildcard_rule_id,
                    "name": "WildcardDependencySpecifier",
                    "shortDescription": {"text": "Dependency uses an unpinned or wildcard version specifier"},
                    "fullDescription": {
                        "text": (
                            "The dependency specifies '*' or 'latest' instead of a bounded version constraint. "
                            "Unpinned dependencies can silently introduce breaking changes and supply-chain risks "
                            "upon upstream releases."
                        )
                    },
                    "help": {
                        "text": "Pin the dependency to a bounded version constraint.",
                        "markdown": (
                            f"### {wildcard_rule_id}: Unpinned Version Specifier\n\n"
                            "Using `*` or `latest` allows arbitrary new upstream versions to be installed automatically.\n\n"
                            "**Remediation:** Pin the dependency to an explicit version constraint (e.g. `^<version>`).\n"
                        ),
                    },
                    "properties": {
                        "tags": ["supply-chain", "best-practice", "unpinned", ecosystem],
                        "problem.severity": "recommendation",
                        "security-severity": "2.0",
                    },
                    "defaultConfiguration": {"level": "note"},
                })
            else:
                rule_index = rule_id_to_index[wildcard_rule_id]

            target_ver = dep.resolved_version or dep.latest_version or "latest"
            recommended_spec = f"^{target_ver}"
            wildcard_results.append({
                "ruleId": wildcard_rule_id,
                "ruleIndex": rule_index,
                "level": "note",
                "message": {
                    "text": (
                        f"Wildcard dependency '{dep.name}' ({dep.version_spec}): "
                        f"Unpinned version specifier. Recommendation: Pin to '{recommended_spec}'."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": manifest_uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {"startLine": 1, "startColumn": 1}
                        }
                    }
                ],
                "properties": {
                    "dependency": {
                        "name": dep.name,
                        "specifier": dep.version_spec,
                        "recommendedSpec": recommended_spec,
                    }
                }
            })

    results: list[dict[str, Any]] = vuln_results + outdated_results + stale_results + deprecated_results + wildcard_results

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Promeia",
                        "version": _get_version(),
                        "informationUri": "https://github.com/eralexfl/promeia",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
