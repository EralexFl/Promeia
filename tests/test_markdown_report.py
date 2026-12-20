from promeia.models.database import Project, Dependency, Vulnerability
from promeia.ui.commons.functions import format_date
from promeia.ui.reporterer.md import generate_report, _get_status_badge


def testformat_date():
    assert format_date(None) == "N/A"
    assert format_date("") == "N/A"
    assert format_date("invalid-date") == "invalid-date"


def test_get_status_badge():
    assert "PASS" in _get_status_badge(95)
    assert "WARNING" in _get_status_badge(70)
    assert "ACTION REQUIRED" in _get_status_badge(40)


def test_generate_markdown_audit_report():
    project = Project(name="demo-app", ecosystem="PyPI", version="1.0.0", path="/demo", score=45)

    dep_vuln = Dependency(
        name="requests",
        version_spec="2.20.0",
        resolved_version="2.20.0",
        has_vulnerabilities=True,
    )
    dep_vuln.vulnerabilities = [
        Vulnerability(
            dependency=dep_vuln,
            osv_id="GHSA-j8r2-6x86-q33q",
            severity="HIGH",
            fixed_version="2.31.0",
            summary="Unintended leak of Proxy-Authorization header",
        )
    ]

    dep_stale = Dependency(
        name="old-lib",
        version_spec="0.1.0",
        stale="ABANDONED",
        latest_update=None,
        last_release_days=1200,
    )
    dep_stale.vulnerabilities = []

    dep_outdated = Dependency(
        name="urllib3",
        version_spec="1.26.5",
        resolved_version="1.26.5",
        is_outdated=True,
        lag_days=400,
        latest_version="2.2.0",
    )
    dep_outdated.vulnerabilities = []

    dep_deprecated = Dependency(
        name="legacy-pkg",
        version_spec="1.0.0",
        is_deprecated=True,
    )
    dep_deprecated.vulnerabilities = []

    dep_wildcard = Dependency(
        name="open-dep",
        version_spec="*",
        resolved_version="3.1.0",
    )
    dep_wildcard.vulnerabilities = []

    deps = [dep_vuln, dep_stale, dep_outdated, dep_deprecated, dep_wildcard]
    report = generate_report(project, dependencies=deps)

    # 1. Executive Summary
    assert "# Security & Dependency Audit Report: demo-app" in report
    assert "## 1. Executive Summary" in report
    assert "Overall Security Posture:** 45/100" in report
    assert "ACTION REQUIRED" in report
    assert "| Audited Dependencies | 5 | Scanned |" in report
    assert "| Vulnerabilities (OSV) | 1 | 🔴 Action Required |" in report

    # 2. Recommended Action Plan
    assert "## 2. Recommended Action Plan" in report
    assert "[P0 - Immediate]" in report
    assert "[P1 - High]" in report
    assert "[P2 - Medium]" in report
    assert "[P3 - Low]" in report

    # 3. Findings tables
    assert "## 3. Security Vulnerabilities (OSV)" in report
    assert "GHSA-j8r2-6x86-q33q" in report
    assert "2.31.0" in report

    assert "## 4. Deprecated Dependencies" in report
    assert "legacy-pkg" in report

    assert "## 5. Stale & Abandoned Dependencies" in report
    assert "old-lib" in report
    assert "N/A" in report  # safe format for latest_update=None

    assert "## 6. Outdated Dependencies (Release Lag)" in report
    assert "urllib3" in report

    assert "## 7. Wildcard & Unpinned Specifiers" in report
    assert "open-dep" in report

    # 4. Inventory
    assert "## 8. Complete Dependency Inventory" in report
    assert "<details>" in report
    assert "<summary>Click to view all 5 audited dependencies</summary>" in report
    assert "</details>" in report


def test_generate_markdown_audit_report_clean():
    project = Project(name="clean-app", ecosystem="PyPI", version="2.0.0", path="/clean", score=100)

    dep_clean = Dependency(
        name="safe-lib",
        version_spec="^1.0.0",
        resolved_version="1.0.0",
        security_score=100,
    )
    dep_clean.vulnerabilities = []

    report = generate_report(project, dependencies=[dep_clean])

    assert "# Security & Dependency Audit Report: clean-app" in report
    assert "🟢 **PASS** (Low Risk)" in report
    assert "🟢 All dependencies are compliant. No immediate actions required." in report
    assert "## 3. Security Vulnerabilities" not in report
    assert "## 4. Deprecated Dependencies" not in report
    assert "## 5. Stale & Abandoned Dependencies" not in report
    assert "## 6. Outdated Dependencies" not in report
    assert "## 7. Wildcard & Unpinned Specifiers" not in report
    assert "## 8. Complete Dependency Inventory" in report
    assert "safe-lib" in report
