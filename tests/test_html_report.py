from __future__ import annotations
from pathlib import Path
from promeia.models.database import Project, Dependency, Vulnerability
from promeia.ui.reporterer.html import generate_report, get_badge, get_styles, render_table
from promeia.ui.reporterer.exporter import export_report


def test_get_badge_thresholds():
    assert "pass" in get_badge(95)
    assert "PASS" in get_badge(80)
    assert "warn" in get_badge(75)
    assert "WARNING" in get_badge(50)
    assert "critical" in get_badge(49)
    assert "ACTION REQUIRED" in get_badge(20)


def test_get_styles_loads_css():
    styles = get_styles()
    assert isinstance(styles, str)
    assert len(styles) > 0
    assert "table" in styles
    assert ".badge" in styles


def test_render_table():
    empty_html = render_table(["A", "B"], [])
    assert "No issues found" in empty_html

    populated_html = render_table(["Col1", "Col2"], [["Val1", "Val2"]])
    assert "<th>Col1</th>" in populated_html
    assert "<td>Val1</td>" in populated_html


def test_generate_html_clean_project():
    project = Project(
        name="clean-app",
        ecosystem="PyPI",
        version="1.0.0",
        path="/clean",
        score=100,
    )
    html_out = generate_report(project, dependencies=[])

    assert "<!DOCTYPE html>" in html_out
    assert "<title>Security Audit Report - clean-app</title>" in html_out
    assert "PASS" in html_out
    assert "Audited with <strong>Promeia SCA Engine</strong>" in html_out
    assert "Google OSV" in html_out
    assert "Audited Dependencies" in html_out
    assert "✔ No issues found." in html_out


def test_generate_html_with_findings():
    project = Project(
        name="vulnerable-app",
        ecosystem="PyPI",
        version="2.0.0",
        path="/vuln",
        score=45,
    )

    dep_vuln = Dependency(
        name="requests",
        version_spec="2.20.0",
        resolved_version="2.20.0",
        dep_type="prod",
        has_vulnerabilities=True,
    )
    dep_vuln.vulnerabilities = [
        Vulnerability(
            dependency=dep_vuln,
            osv_id="GHSA-1234",
            severity="CRITICAL",
            fixed_version="2.31.0",
            summary="Critical remote execution bug",
        )
    ]

    dep_outdated = Dependency(
        name="urllib3",
        version_spec="1.25.0",
        resolved_version="1.25.0",
        is_outdated=True,
        lag_days=400,
        latest_version="2.2.0",
    )
    dep_outdated.vulnerabilities = []

    dep_stale = Dependency(
        name="old-pkg",
        version_spec="0.1.0",
        stale="ABANDONED",
        last_release_days=1200,
    )
    dep_stale.vulnerabilities = []

    dep_deprecated = Dependency(
        name="dead-lib",
        version_spec="1.0.0",
        is_deprecated=True,
    )
    dep_deprecated.vulnerabilities = []

    dep_wildcard = Dependency(
        name="open-lib",
        version_spec="*",
        resolved_version="3.0.0",
    )
    dep_wildcard.vulnerabilities = []

    deps = [dep_vuln, dep_outdated, dep_stale, dep_deprecated, dep_wildcard]
    html_out = generate_report(project, dependencies=deps)

    assert "ACTION REQUIRED" in html_out
    assert "GHSA-1234" in html_out
    assert "https://osv.dev/vulnerability/GHSA-1234" in html_out
    assert "Critical remote execution bug" in html_out
    assert "urllib3" in html_out
    assert "old-pkg" in html_out
    assert "dead-lib" in html_out
    assert "DEPRECATED" in html_out
    assert "open-lib" in html_out


def test_html_report_xss_escaping():
    project = Project(
        name="<script>alert('xss')</script>",
        ecosystem="PyPI",
        version="1.0.0",
        path="/xss",
        score=50,
    )
    dep_malicious = Dependency(
        name="<b>evil-pkg</b>",
        version_spec="1.0.0",
    )
    dep_malicious.vulnerabilities = []

    html_out = generate_report(project, dependencies=[dep_malicious])
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out
    assert "&lt;b&gt;evil-pkg&lt;/b&gt;" in html_out


def test_export_report_html(tmp_path: Path):
    project = Project(
        name="export-test",
        ecosystem="PyPI",
        version="1.0.0",
        path="/test",
        score=90,
    )
    export_report(project, dependencies=[], output=tmp_path, format="html")

    target_file = tmp_path / "export-test.html"
    assert target_file.exists()
    content = target_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "export-test" in content
