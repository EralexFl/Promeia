from __future__ import annotations
from rich.console import Console
from promeia.models.database import Project, Dependency, Vulnerability
from promeia.ui.dashboard import get_severity_color, resolve_recommended_version, render_dashboard


def test_get_severity_color():
    assert get_severity_color("CRITICAL") == "red"
    assert get_severity_color("high") == "red"
    assert get_severity_color("MEDIUM") == "yellow"
    assert get_severity_color("low") == "green"
    assert get_severity_color("STALE") == "yellow"
    assert get_severity_color("ABANDONED") == "red"
    assert get_severity_color(None) == "white"
    assert get_severity_color("unknown") == "white"


def test_resolve_recommended_version_with_fixes():
    project = Project(name="test-project", path="/tmp/test")
    dep = Dependency(name="foo", version_spec="1.0.0", project=project, has_vulnerabilities=True, latest_version="2.0.0")

    v1 = Vulnerability(dependency=dep, fixed_version="1.1.0")
    v2 = Vulnerability(dependency=dep, fixed_version="1.2.0")
    dep.vulnerabilities = [v1, v2]

    rec = resolve_recommended_version(dep)
    assert rec == "1.2.0"


def test_resolve_recommended_version_outdated():
    dep = Dependency(name="foo", version_spec="1.0.0", is_outdated=True, latest_version="2.0.0")
    dep.vulnerabilities = []
    assert resolve_recommended_version(dep) == "2.0.0"


def test_resolve_recommended_version_up_to_date():
    dep = Dependency(name="foo", version_spec="1.0.0")
    dep.vulnerabilities = []
    assert resolve_recommended_version(dep) == "-"


def test_render_dashboard_output():
    console = Console(record=True, width=100)
    project = Project(name="sample-app", ecosystem="PyPI", version="1.0.0", path="/app", score=60)
    
    dep1 = Dependency(name="requests", version_spec="2.25.1", has_vulnerabilities=True)
    dep1.vulnerabilities = [Vulnerability(dependency=dep1, osv_id="GHSA-1234", severity="HIGH", fixed_version="2.31.0")]

    dep2 = Dependency(name="urllib3", version_spec="1.26.5", is_outdated=True, lag_days=400)
    dep2.vulnerabilities = []

    dep3 = Dependency(name="old-pkg", version_spec="0.1.0", stale="ABANDONED")
    dep3.vulnerabilities = []

    dep4 = Dependency(name="dead-lib", version_spec="1.0.0", is_deprecated=True)
    dep4.vulnerabilities = []

    render_dashboard(project, dependencies=[dep1, dep2, dep3, dep4], console=console)
    output = console.export_text()

    assert "sample-app" in output
    assert "PyPI" in output
    assert "requests" in output
    assert "GHSA-1234" in output
    assert "urllib3" in output
    assert "old-pkg" in output
    assert "dead-lib" in output
    assert "DEPRECATED" in output
