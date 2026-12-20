from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from promeia import cli as cli_module
from promeia.cli import cli
from promeia.commands import audit as audit_module
from promeia.models.database import Dependency, Project


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def captured(monkeypatch):
    calls: dict = {}

    def fake_audit_command(path: Path, **kwargs) -> int:
        calls["path"] = path
        calls["kwargs"] = kwargs
        return kwargs.pop("_exit_code", 0)

    monkeypatch.setattr(cli_module, "audit_command", fake_audit_command)
    return calls


def test_cli_propagates_zero_exit_code(runner, captured):
    result = runner.invoke(cli, ["audit", "."])
    assert result.exit_code == 0


def test_cli_propagates_gate_exit_code(runner, monkeypatch):
    monkeypatch.setattr(cli_module, "audit_command", lambda path, **kwargs: 1)
    result = runner.invoke(cli, ["audit", "."])
    assert result.exit_code == 1


def test_cli_converts_value_error_to_usage_error(runner, monkeypatch):
    def explode(path, **kwargs):
        raise ValueError("Invalid format 'xml'.")

    monkeypatch.setattr(cli_module, "audit_command", explode)
    result = runner.invoke(cli, ["audit", "."])
    assert result.exit_code == 2
    assert "Invalid format" in result.output


def test_cli_forwards_gate_flags(runner, captured):
    result = runner.invoke(cli, [
        "audit", ".",
        "--fail-under", "70",
        "--fail-on", "HIGH",
        "--fail-under-dependency", "50",
        "--fail-on-deprecated",
        "--fail-on-stale", "STALE",
        "--fail-on-outdated-days", "365",
        "--fail-on-wildcard",
    ])
    assert result.exit_code == 0
    kwargs = captured["kwargs"]
    assert kwargs["fail_under"] == 70
    assert kwargs["fail_on"] == "high"
    assert kwargs["fail_under_dependency"] == 50
    assert kwargs["fail_on_deprecated"] is True
    assert kwargs["fail_on_stale"] == "stale"
    assert kwargs["fail_on_outdated_days"] == 365
    assert kwargs["fail_on_wildcard"] is True


def test_cli_collects_repeated_formats(runner, captured):
    result = runner.invoke(cli, ["audit", ".", "-f", "gh", "-f", "sarif"])
    assert result.exit_code == 0
    assert captured["kwargs"]["formats"] == ("gh", "sarif")


def test_cli_accepts_threads_alias(runner, captured):
    result = runner.invoke(cli, ["audit", ".", "--threads", "4"])
    assert result.exit_code == 0
    assert captured["kwargs"]["thread"] == 4


def test_cli_accepts_unknown_severity(runner, captured):
    result = runner.invoke(cli, ["audit", ".", "--fail-on", "unknown"])
    assert result.exit_code == 0
    assert captured["kwargs"]["fail_on"] == "unknown"


def test_cli_no_dashboard_flag(runner, captured):
    result = runner.invoke(cli, ["audit", ".", "--no-dashboard"])
    assert result.exit_code == 0
    assert captured["kwargs"]["no_dashboard"] is True


def test_cli_verbose_flag(runner, captured):
    result = runner.invoke(cli, ["audit", ".", "-v"])
    assert result.exit_code == 0
    assert captured["kwargs"]["verbose"] is True


def test_cli_rejects_invalid_fail_under(runner):
    result = runner.invoke(cli, ["audit", ".", "--fail-under", "101"])
    assert result.exit_code == 2


def test_cli_rejects_invalid_severity(runner):
    result = runner.invoke(cli, ["audit", ".", "--fail-on", "severe"])
    assert result.exit_code == 2


# ---------------------------------------------------------------------------
# audit_command orchestration
# ---------------------------------------------------------------------------

@pytest.fixture
def pipeline(monkeypatch):
    calls = {"dashboard": [], "export": [], "publish": [], "outputs": [], "audited": []}
    project = Project(name="demo", path="/tmp/demo", score=90)
    dependency = Dependency(name="requests", version_spec="1.0.0")
    dependency.vulnerabilities = []
    results = [(project, [dependency])]

    monkeypatch.setattr(audit_module, "scan_project", lambda path, verbose=False: results)
    monkeypatch.setattr(
        audit_module,
        "_audit_project",
        lambda project, dependencies, thread, verbose: calls["audited"].append(project.name),
    )
    monkeypatch.setattr(
        audit_module,
        "render_dashboard",
        lambda project, dependencies: calls["dashboard"].append(project.name),
    )
    monkeypatch.setattr(
        audit_module,
        "export_report",
        lambda project, dependencies, output=None, format=None, verbose=False: calls["export"].append(format),
    )
    monkeypatch.setattr(
        audit_module.github,
        "publish",
        lambda project, dependencies=None: calls["publish"].append(project.name),
    )
    monkeypatch.setattr(
        audit_module.github,
        "write_outputs",
        lambda results, exit_code=0: calls["outputs"].append(exit_code),
    )
    return calls


def test_audit_command_returns_policy_exit_code(pipeline):
    code = audit_module.audit_command(Path("."), fail_under=95)
    assert code == 1


def test_audit_command_no_dashboard(pipeline):
    audit_module.audit_command(Path("."), no_dashboard=True)
    assert pipeline["dashboard"] == []


def test_audit_command_exports_all_formats(pipeline):
    audit_module.audit_command(Path("."), formats=("all",))
    assert pipeline["export"] == [["md", "json", "html", "sarif"]]


def test_audit_command_output_without_format_defaults_to_markdown(pipeline):
    audit_module.audit_command(Path("."), output=Path("reports"))
    assert pipeline["export"] == [["md"]]


def test_audit_command_publishes_github_report(pipeline):
    audit_module.audit_command(Path("."), formats=("gh",))
    assert pipeline["publish"] == ["demo"]
    assert pipeline["outputs"] == [0]
    assert pipeline["export"] == []


def test_audit_command_returns_zero_without_manifests(monkeypatch):
    notices: list[str] = []
    monkeypatch.setattr(audit_module, "scan_project", lambda path, verbose=False: [])
    monkeypatch.setattr(audit_module.github, "emit_notice", lambda message: notices.append(message))

    code = audit_module.audit_command(Path("."))

    assert code == 0
    assert notices == ["No dependency manifests found"]
