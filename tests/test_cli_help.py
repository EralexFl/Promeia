from __future__ import annotations

import re

import pytest
from click.testing import CliRunner

from promeia.cli import cli


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_group_help(runner, flag):
    result = runner.invoke(cli, [flag])

    assert result.exit_code == 0
    assert "Promeia audits project dependencies" in result.output
    assert "Exit codes" in result.output
    assert "PROMEIA_DB_PATH" in result.output


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_audit_help(runner, flag):
    result = runner.invoke(cli, ["audit", flag])

    assert result.exit_code == 0
    assert "Quality gates are opt-in" in result.output
    assert "Reports:" in result.output
    assert "PROMEIA_DB_PATH" in result.output


def test_audit_help_documents_threads_alias(runner):
    result = runner.invoke(cli, ["audit", "-h"])

    assert "--threads" in result.output


def test_version(runner):
    result = runner.invoke(cli, ["--version"])

    assert result.exit_code == 0
    assert re.search(r"version \d+\.\d+\.\d+", result.output)


def test_version_short_flag(runner):
    result = runner.invoke(cli, ["-v"])

    assert result.exit_code == 0
    assert re.search(r"version \d+\.\d+\.\d+", result.output)
