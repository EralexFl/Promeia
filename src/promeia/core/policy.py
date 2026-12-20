from __future__ import annotations

from promeia.models.database import Dependency, Project
from promeia.models.policy import PolicyViolation, PolicyResult, SEVERITY_ORDER

KNOWN_SEVERITIES = frozenset(SEVERITY_ORDER)
DISABLED = {"", "none", "unknown"}
STALE_ORDER: dict[str, int] = {"STALE": 1, "ABANDONED": 2}
WILDCARDS = ("*", "latest")


def _normalize_severity(severity: str | None) -> str:
    """Normalize a raw severity into a known level, falling back to UNKNOWN."""
    value = (severity or "").strip().upper()
    if value == "MODERATE":
        return "MEDIUM"
    return value if value in KNOWN_SEVERITIES else "UNKNOWN"


def _resolve_threshold(fail_on: str | None) -> int | None:
    """Return the minimum vulnerability severity rank, or None when disabled."""
    if fail_on is None or fail_on.strip().lower() in DISABLED:
        return None

    severity = _normalize_severity(fail_on)
    if severity == "UNKNOWN":
        raise ValueError(f"Unknown fail-on severity: {fail_on!r}")

    return SEVERITY_ORDER[severity]


def _resolve_stale_threshold(fail_on_stale: str | None) -> int | None:
    """Return the minimum staleness rank, or None when disabled."""
    if fail_on_stale is None or fail_on_stale.strip().lower() in DISABLED:
        return None

    level = fail_on_stale.strip().upper()
    if level not in STALE_ORDER:
        raise ValueError(f"Unknown fail-on-stale value: {fail_on_stale!r}")

    return STALE_ORDER[level]


def evaluate_policy(
    results: list[tuple[Project, list[Dependency]]],
    fail_under: int | None = None,
    fail_on: str | None = None,
    fail_under_dependency: int | None = None,
    fail_on_deprecated: bool = False,
    fail_on_stale: str | None = None,
    fail_on_outdated_days: int | None = None,
    fail_on_wildcard: bool = False,
) -> PolicyResult:
    """Evaluate quality gates across all audited projects.

    Every gate is opt-in and orthogonal; omitting all of them keeps the legacy
    score/vulnerability behaviour. ``fail_on_stale`` relies on the ``stale``
    field, which is populated by ``calculate_project_score``, so the scorer must
    run before this function. ``fail_on_outdated_days`` ignores outdated
    dependencies whose ``lag_days`` is unknown, since a day threshold cannot be
    proven without it.
    """
    vuln_threshold = _resolve_threshold(fail_on)
    stale_threshold = _resolve_stale_threshold(fail_on_stale)

    if not results:
        return PolicyResult(exit_code=0, violations=())

    violations: list[PolicyViolation] = []

    for project, dependencies in results:
        score = project.score if project.score is not None else 100
        if fail_under is not None and score < fail_under:
            violations.append(PolicyViolation(
                project=project.name,
                kind="score",
                detail=f"Score {score} is below the required minimum {fail_under}.",
            ))

        for dependency in dependencies:
            if vuln_threshold is not None:
                for vulnerability in dependency.vulnerabilities:
                    severity = _normalize_severity(vulnerability.severity)
                    if severity == "UNKNOWN":
                        continue
                    if SEVERITY_ORDER[severity] >= vuln_threshold:
                        advisory = vulnerability.osv_id or vulnerability.name or "unknown advisory"
                        violations.append(PolicyViolation(
                            project=project.name,
                            kind="vulnerability",
                            detail=(
                                f"{severity} advisory {advisory} affects '{dependency.name}' "
                                f"and meets the fail-on threshold '{fail_on}'."
                            ),
                        ))

            if fail_under_dependency is not None:
                dependency_score = (
                    dependency.security_score
                    if dependency.security_score is not None
                    else 100
                )
                if dependency_score < fail_under_dependency:
                    violations.append(PolicyViolation(
                        project=project.name,
                        kind="security-score",
                        detail=(
                            f"Dependency '{dependency.name}' scores {dependency_score}, "
                            f"below the required minimum {fail_under_dependency}."
                        ),
                    ))

            if fail_on_deprecated and dependency.is_deprecated:
                violations.append(PolicyViolation(
                    project=project.name,
                    kind="deprecated",
                    detail=f"Dependency '{dependency.name}' is deprecated or inactive upstream.",
                ))

            if fail_on_wildcard and dependency.version_spec in WILDCARDS:
                violations.append(PolicyViolation(
                    project=project.name,
                    kind="wildcard",
                    detail=(
                        f"Dependency '{dependency.name}' uses an unpinned specifier "
                        f"'{dependency.version_spec}'."
                    ),
                ))

            if stale_threshold is not None:
                stale_level = (dependency.stale or "").strip().upper()
                if STALE_ORDER.get(stale_level, 0) >= stale_threshold:
                    violations.append(PolicyViolation(
                        project=project.name,
                        kind="stale",
                        detail=f"Dependency '{dependency.name}' is {stale_level.lower()}.",
                    ))

            if (
                fail_on_outdated_days is not None
                and dependency.is_outdated
                and dependency.lag_days is not None
                and dependency.lag_days > fail_on_outdated_days
            ):
                violations.append(PolicyViolation(
                    project=project.name,
                    kind="outdated",
                    detail=(
                        f"Dependency '{dependency.name}' is {dependency.lag_days} days behind "
                        f"(threshold: {fail_on_outdated_days})."
                    ),
                ))

    return PolicyResult(exit_code=1 if violations else 0, violations=tuple(violations))
