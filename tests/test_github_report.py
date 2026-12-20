from __future__ import annotations

import pytest

from promeia.models.database import Dependency, Project, Vulnerability
from promeia.ui.reporterer import github


def make_project(name: str = "demo", score: int | None = 90, path: str = "/repo/app") -> Project:
    return Project(name=name, version="1.0.0", path=path, score=score, manifest_path=f"{path}/pyproject.toml")


def make_dependency(name: str = "requests", **fields) -> Dependency:
    dependency = Dependency(name=name, version_spec=fields.pop("version_spec", "1.0.0"))
    dependency.vulnerabilities = []
    for field, value in fields.items():
        setattr(dependency, field, value)
    return dependency


def make_vulnerability(severity: str = "HIGH", osv_id: str | None = "GHSA-test") -> Vulnerability:
    return Vulnerability(
        osv_id=osv_id,
        name="",
        severity=severity,
        fixed_version="2.0.0",
        summary="Test advisory.",
    )


def test_is_github_actions(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert github.is_github_actions() is False
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert github.is_github_actions() is True
    monkeypatch.setenv("GITHUB_ACTIONS", "TRUE")
    assert github.is_github_actions() is True


@pytest.mark.parametrize(
    ("score", "alert"),
    [(20, "CAUTION"), (50, "WARNING"), (79, "WARNING"), (80, "NOTE"), (100, "NOTE")],
)
def test_generate_report_alert_levels(score, alert):
    report = github.generate_report(make_project(score=score), [make_dependency()])
    assert f"> [!{alert}]" in report


def test_generate_report_contains_metrics_and_links():
    dependency = make_dependency(
        "lodash",
        is_outdated=True,
        lag_days=800,
        latest_version="5.0.0",
        is_deprecated=True,
        stale="ABANDONED",
        version_spec="*",
    )
    dependency.vulnerabilities = [make_vulnerability("HIGH", osv_id="GHSA-1234")]
    others = [make_dependency("clean")]

    report = github.generate_report(make_project("app", score=45), [dependency, *others])

    assert "## app" in report
    assert "| Dependencies | 2 |" in report
    assert "| Vulnerabilities | 1 |" in report
    assert "| Outdated | 1 |" in report
    assert "| Stale / Abandoned | 1 |" in report
    assert "| Deprecated | 1 |" in report
    assert "| Wildcards | 1 |" in report
    assert "https://osv.dev/vulnerability/GHSA-1234" in report
    assert "<details>" in report


def test_generate_report_omits_empty_sections():
    report = github.generate_report(make_project(), [make_dependency()])
    assert "<details>" not in report


def test_generate_report_uses_backref_when_dependencies_are_omitted():
    project = make_project()
    dependency = make_dependency()
    project.dependencies = [dependency]
    report = github.generate_report(project)
    assert "| Dependencies | 1 |" in report


def test_write_step_summary_appends_and_writes_header_once(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))

    github.write_step_summary("## first\n")
    github.write_step_summary("## second")

    content = summary.read_text(encoding="utf-8")
    assert content.count("# Promeia Dependency Audit") == 1
    assert "## first" in content
    assert "## second\n" in content


def test_write_step_summary_is_noop_without_environment(monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    github.write_step_summary("## ignored")


def test_esaping_helpers():
    assert github._escape_data("100%\nline") == "100%25%0Aline"
    assert github._escape_property("a:b,c") == "a%3Ab%2Cc"


def test_relative_path_uses_workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    project = make_project(path=str(tmp_path / "sub" / "app"))
    assert github._relative_path(project) == "sub/app/pyproject.toml"


def test_relative_path_keeps_external_paths(monkeypatch):
    monkeypatch.setenv("GITHUB_WORKSPACE", "/workspace")
    project = make_project(path="/elsewhere/app")
    assert github._relative_path(project) == "/elsewhere/app/pyproject.toml"


def test_emit_annotations_formats_and_caps(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_WORKSPACE", "/repo")
    dependency = make_dependency("unsafe")
    dependency.vulnerabilities = [make_vulnerability("CRITICAL", osv_id=f"GHSA-{index}") for index in range(15)]

    github.emit_annotations(make_project(path="/repo/app"), [dependency])
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]

    assert len(lines) == github.MAX_ANNOTATIONS_PER_LEVEL
    assert all(line.startswith("::error ") for line in lines)
    assert "file=app/pyproject.toml" in lines[0]
    assert "title=CRITICAL · unsafe" in lines[0]


def test_emit_annotations_for_warnings(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_WORKSPACE", "/repo")
    dependency = make_dependency(
        "old",
        is_outdated=True,
        lag_days=900,
        latest_version="2.0.0",
        is_deprecated=True,
        stale="STALE",
        version_spec="latest",
    )

    github.emit_annotations(make_project(path="/repo/app"), [dependency])
    output = capsys.readouterr().out

    assert output.count("::warning ") == 4
    assert "title=Outdated · old" in output
    assert "title=STALE · old" in output
    assert "title=Deprecated · old" in output
    assert "title=Unpinned · old" in output


def test_publish_fallback_prints_markdown(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))

    github.publish(make_project(), [make_dependency()])
    captured = capsys.readouterr()

    assert "## demo" in captured.out
    assert "not running in GitHub Actions" in captured.err
    assert not (tmp_path / "summary.md").exists()


def test_publish_in_actions_writes_summary_and_annotations(tmp_path, monkeypatch, capsys):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_WORKSPACE", "/repo")

    dependency = make_dependency("requests")
    dependency.vulnerabilities = [make_vulnerability("HIGH")]
    github.publish(make_project(path="/repo/app"), [dependency])
    captured = capsys.readouterr()

    assert "## demo" in summary.read_text(encoding="utf-8")
    assert "::error " in captured.out
    assert captured.err == ""


def test_write_outputs_aggregates_projects(tmp_path, monkeypatch):
    output = tmp_path / "outputs.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    first = make_dependency("a")
    first.vulnerabilities = [make_vulnerability("CRITICAL")]
    second = make_dependency("b", is_outdated=True, lag_days=500, is_deprecated=True, version_spec="*")

    results = [
        (make_project("one", score=90), [first]),
        (make_project("two", score=40), [second]),
    ]
    values = github.write_outputs(results, exit_code=1)

    assert values["score"] == 40
    assert values["projects"] == 2
    assert values["dependencies"] == 2
    assert values["vulnerabilities"] == 1
    assert values["critical"] == 1
    assert values["outdated"] == 1
    assert values["deprecated"] == 1
    assert values["wildcards"] == 1
    assert values["gate"] == "fail"

    content = output.read_text(encoding="utf-8")
    assert "score=40" in content
    assert "gate=fail" in content


def test_write_outputs_without_results():
    values = github.write_outputs([])
    assert values["score"] == 0
    assert values["projects"] == 0
    assert values["gate"] == "pass"


def test_emit_notice_only_in_actions(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    github.emit_notice("ignored")
    assert capsys.readouterr().out == ""

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    github.emit_notice("No dependency manifests found")
    assert capsys.readouterr().out.strip() == "::notice::No dependency manifests found"
