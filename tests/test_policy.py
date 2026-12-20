from __future__ import annotations

import pytest

from promeia.core.policy import (
    _normalize_severity,
    _resolve_stale_threshold,
    _resolve_threshold,
    evaluate_policy,
)
from promeia.models.database import Dependency, Project, Vulnerability
from promeia.models.policy import SEVERITY_ORDER


def make_project(name: str = "demo", score: int | None = 100) -> Project:
    return Project(name=name, path=f"/tmp/{name}", score=score)


def make_dependency(name: str = "requests", **fields) -> Dependency:
    dependency = Dependency(name=name, version_spec=fields.pop("version_spec", "1.0.0"))
    dependency.vulnerabilities = []
    for field, value in fields.items():
        setattr(dependency, field, value)
    return dependency


def make_vulnerability(severity: str | None, osv_id: str | None = "GHSA-test") -> Vulnerability:
    return Vulnerability(osv_id=osv_id, name="", severity=severity, fixed_version="2.0.0")


def run(results, **kwargs):
    return evaluate_policy(results, **kwargs)


# ---------------------------------------------------------------------------
# Normalization and threshold resolution
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("critical", "CRITICAL"),
        (" HIGH ", "HIGH"),
        ("Moderate", "MEDIUM"),
        ("moderate", "MEDIUM"),
        (None, "UNKNOWN"),
        ("", "UNKNOWN"),
        ("bogus", "UNKNOWN"),
    ],
)
def test_normalize_severity(raw, expected):
    assert _normalize_severity(raw) == expected


@pytest.mark.parametrize("fail_on", [None, "", "none", "NONE", "unknown"])
def test_resolve_threshold_disabled(fail_on):
    assert _resolve_threshold(fail_on) is None


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("low", 1), ("medium", 2), ("moderate", 2), ("high", 3), ("critical", 4)],
)
def test_resolve_threshold_ranks(fail_on, expected):
    assert _resolve_threshold(fail_on) == expected


def test_resolve_threshold_rejects_typos():
    with pytest.raises(ValueError, match="fail-on"):
        _resolve_threshold("hgih")


@pytest.mark.parametrize("fail_on_stale", [None, "", "none", "unknown"])
def test_resolve_stale_threshold_disabled(fail_on_stale):
    assert _resolve_stale_threshold(fail_on_stale) is None


@pytest.mark.parametrize(("value", "expected"), [("stale", 1), ("ABANDONED", 2)])
def test_resolve_stale_threshold_ranks(value, expected):
    assert _resolve_stale_threshold(value) == expected


def test_resolve_stale_threshold_rejects_typos():
    with pytest.raises(ValueError, match="fail-on-stale"):
        _resolve_stale_threshold("old")


# ---------------------------------------------------------------------------
# Empty input and legacy behaviour
# ---------------------------------------------------------------------------

def test_empty_results_pass_even_with_gates():
    result = run([], fail_under=70, fail_on="high")
    assert result.exit_code == 0
    assert result.violations == ()


def test_no_gates_and_clean_project_pass():
    result = run([(make_project(), [make_dependency()])])
    assert result.exit_code == 0
    assert result.violations == ()


def test_no_gates_with_critical_vulnerability_still_passes():
    dependency = make_dependency()
    dependency.vulnerabilities = [make_vulnerability("CRITICAL")]
    result = run([(make_project(), [dependency])])
    assert result.exit_code == 0
    assert result.violations == ()


def test_fail_on_disabled_strings_pass():
    dependency = make_dependency()
    dependency.vulnerabilities = [make_vulnerability("CRITICAL")]
    for disabled in (None, "", "none", "unknown"):
        result = run([(make_project(), [dependency])], fail_on=disabled)
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# Score gate
# ---------------------------------------------------------------------------

def test_score_equal_to_threshold_passes():
    result = run([(make_project(score=70), [make_dependency()])], fail_under=70)
    assert result.exit_code == 0


def test_score_below_threshold_fails():
    result = run([(make_project(score=69), [make_dependency()])], fail_under=70)
    assert result.exit_code == 1
    assert [violation.kind for violation in result.violations] == ["score"]


def test_score_none_is_treated_as_full_score():
    result = run([(make_project(score=None), [make_dependency()])], fail_under=100)
    assert result.exit_code == 0


@pytest.mark.parametrize("fail_under", [0, 100])
def test_score_threshold_boundaries(fail_under):
    score = 0 if fail_under == 0 else 100
    result = run([(make_project(score=score), [make_dependency()])], fail_under=fail_under)
    assert result.exit_code == 0


def test_score_gate_reports_the_failing_project():
    results = [
        (make_project("ok", score=90), [make_dependency()]),
        (make_project("bad", score=40), [make_dependency()]),
    ]
    result = run(results, fail_under=70)
    assert result.exit_code == 1
    assert {violation.project for violation in result.violations} == {"bad"}


# ---------------------------------------------------------------------------
# Vulnerability gate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("severity", "fail_on", "expected"),
    [
        ("CRITICAL", "high", 1),
        ("HIGH", "high", 1),
        ("MEDIUM", "high", 0),
        ("LOW", "high", 0),
        ("MODERATE", "medium", 1),
        ("MODERATE", "high", 0),
        ("HIGH", "LOW", 1),
        ("UNKNOWN", "low", 0),
        (None, "low", 0),
    ],
)
def test_vulnerability_gate(severity, fail_on, expected):
    dependency = make_dependency()
    dependency.vulnerabilities = [make_vulnerability(severity)]
    result = run([(make_project(), [dependency])], fail_on=fail_on)
    assert result.exit_code == expected


def test_vulnerability_detail_contains_advisory_and_dependency():
    dependency = make_dependency("lodash")
    dependency.vulnerabilities = [make_vulnerability("HIGH", osv_id="GHSA-1234")]
    result = run([(make_project("app"), [dependency])], fail_on="high")
    detail = result.violations[0].detail
    assert "HIGH" in detail
    assert "GHSA-1234" in detail
    assert "lodash" in detail


def test_vulnerability_without_advisory_id_uses_fallback():
    dependency = make_dependency()
    vulnerability = make_vulnerability("HIGH", osv_id=None)
    vulnerability.name = ""
    dependency.vulnerabilities = [vulnerability]
    result = run([(make_project(), [dependency])], fail_on="high")
    assert "unknown advisory" in result.violations[0].detail


def test_vulnerabilities_in_multiple_projects_are_all_reported():
    first = make_dependency("a")
    first.vulnerabilities = [make_vulnerability("HIGH", osv_id="GHSA-a")]
    second = make_dependency("b")
    second.vulnerabilities = [make_vulnerability("CRITICAL", osv_id="GHSA-b")]
    result = run([(make_project("one"), [first]), (make_project("two"), [second])], fail_on="high")
    assert result.exit_code == 1
    assert {violation.project for violation in result.violations} == {"one", "two"}


# ---------------------------------------------------------------------------
# Dependency score gate
# ---------------------------------------------------------------------------

def test_dependency_score_below_threshold_fails():
    result = run(
        [(make_project(), [make_dependency(security_score=40)])],
        fail_under_dependency=50,
    )
    assert result.exit_code == 1
    assert result.violations[0].kind == "security-score"


def test_dependency_score_equal_or_above_passes():
    result = run(
        [(make_project(), [make_dependency(security_score=50)])],
        fail_under_dependency=50,
    )
    assert result.exit_code == 0


def test_dependency_score_none_is_treated_as_full_score():
    dependency = make_dependency()
    dependency.security_score = None
    result = run([(make_project(), [dependency])], fail_under_dependency=50)
    assert result.exit_code == 0


# ---------------------------------------------------------------------------
# Deprecated, wildcard, stale and outdated gates
# ---------------------------------------------------------------------------

def test_deprecated_gate():
    deprecated = make_dependency(is_deprecated=True)
    clean = make_dependency("clean")
    assert run([(make_project(), [deprecated])], fail_on_deprecated=True).exit_code == 1
    assert run([(make_project(), [clean])], fail_on_deprecated=True).exit_code == 0
    assert run([(make_project(), [deprecated])]).exit_code == 0


@pytest.mark.parametrize(("spec", "expected"), [("*", 1), ("latest", 1), ("^1.0.0", 0)])
def test_wildcard_gate(spec, expected):
    dependency = make_dependency(version_spec=spec)
    result = run([(make_project(), [dependency])], fail_on_wildcard=True)
    assert result.exit_code == expected


@pytest.mark.parametrize(
    ("stale", "fail_on_stale", "expected"),
    [
        ("STALE", "stale", 1),
        ("STALE", "abandoned", 0),
        ("ABANDONED", "stale", 1),
        ("ABANDONED", "abandoned", 1),
        (None, "stale", 0),
    ],
)
def test_stale_gate(stale, fail_on_stale, expected):
    result = run([(make_project(), [make_dependency(stale=stale)])], fail_on_stale=fail_on_stale)
    assert result.exit_code == expected


@pytest.mark.parametrize(
    ("is_outdated", "lag_days", "expected"),
    [
        (True, 400, 1),
        (True, 300, 0),
        (True, None, 0),
        (False, 400, 0),
    ],
)
def test_outdated_gate(is_outdated, lag_days, expected):
    dependency = make_dependency(is_outdated=is_outdated, lag_days=lag_days)
    result = run([(make_project(), [dependency])], fail_on_outdated_days=365)
    assert result.exit_code == expected


def test_all_gates_combined_report_every_kind():
    dependency = make_dependency(
        "everything-wrong",
        version_spec="*",
        is_deprecated=True,
        stale="ABANDONED",
        is_outdated=True,
        lag_days=1200,
        security_score=10,
    )
    dependency.vulnerabilities = [make_vulnerability("CRITICAL", osv_id="GHSA-x")]
    result = run(
        [(make_project(score=20), [dependency])],
        fail_under=70,
        fail_on="high",
        fail_under_dependency=50,
        fail_on_deprecated=True,
        fail_on_stale="stale",
        fail_on_outdated_days=365,
        fail_on_wildcard=True,
    )
    assert result.exit_code == 1
    assert {violation.kind for violation in result.violations} == {
        "score",
        "vulnerability",
        "security-score",
        "deprecated",
        "stale",
        "outdated",
        "wildcard",
    }
