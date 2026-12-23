<p align="center">
  <img src="img/promeia.png" alt="Promeia" width="140">
</p>

<h1 align="center">Promeia</h1>

<p align="center">
  <strong>Dependency auditing, security scoring and quality gates for Python and Node.js projects, from your terminal or CI.</strong>
</p>

<p align="center">
  <a href="https://github.com/EralexFl/Promeia/actions/workflows/ci.yml"><img src="https://github.com/EralexFl/Promeia/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-Apache--2.0-purple" alt="License: Apache-2.0">
  <img src="https://img.shields.io/badge/status-beta-orange" alt="Beta">
</p>

---

Promeia audits the dependencies of a project: it detects manifest files, checks
direct dependencies against PyPI/npm metadata and OSV, scores the project, and
reports vulnerabilities, outdated packages, stale/abandoned dependencies,
deprecated packages, and unpinned specifiers.

## Features

- **Multi-ecosystem manifests**: `pyproject.toml`, `requirements.txt` and `package.json`, including dev, peer and optional dependencies.
- **Vulnerability intelligence**: batch queries against the [OSV](https://osv.dev) database with severity, CVSS vectors and fixed versions.
- **Live registry metadata**: latest versions, release dates and yanked/deprecated flags from PyPI and npm.
- **Deterministic security score**: 0–100 score per dependency and per project, with a full breakdown of every deduction.
- **Drift and staleness detection**: outdated packages, release lag, and stale or abandoned upstreams.
- **Quality gates**: fail your CI when score, severity, staleness or deprecation thresholds are crossed.
- **Multi-format reports**: terminal dashboard plus `md`, `json`, `html`, `sarif` and GitHub Actions outputs.
- **GitHub Actions ready**: composite action with SARIF upload to code scanning.
- **Audit history**: results persisted in a local SQLite database.

## Table of Contents

- [Installation](#installation)
- [Usage](#usage)
  - [Reports](#reports)
  - [Quality gates](#quality-gates)
- [How it works](#how-it-works)
- [GitHub Actions](#github-actions)
- [Configuration](#configuration)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Installation

```bash
pip install promeia-audit
```

## Usage

```bash
promeia audit [PATH]
```

`PATH` defaults to the current directory. Promeia looks for `pyproject.toml`,
`package.json`, and `requirements.txt`.

Run `promeia -h` for an overview and `promeia audit -h` for every option.

| Option | Description |
| --- | --- |
| `-v, --verbose` | Show progress details while scanning and checking packages |
| `-t, --thread, --threads N` | Worker threads for dependency checks (default: `1`, capped at CPU count) |
| `-o, --output DIR` | Directory for file reports (default: current directory) |
| `-f, --format FORMAT` | Report format; repeat the flag to export several |
| `--no-dashboard` | Skip the terminal dashboard (reports are still written) |

### Reports

```bash
promeia audit .                       # terminal dashboard only
promeia audit . -f md -o reports      # reports/<project>.md
promeia audit . -f all -o reports     # md, json, html and sarif
promeia audit . -f gh                 # GitHub Actions summary/annotations
```

`-f/--format` can be repeated. Available formats: `md`, `json`, `html`, `sarif`,
`gh`, `all`.

- `gh` never writes a file: inside GitHub Actions it appends to the Step Summary,
  emits annotations, and writes job outputs; outside Actions it prints the
  Markdown to stdout and a notice to stderr.
- `all` expands to `md`, `json`, `html`, and `sarif`.

### Quality gates

All gates are opt-in. Without them the command always exits `0` and only
reports findings.

| Flag | Fails when |
| --- | --- |
| `--fail-under N` | a project score is below `N` |
| `--fail-on SEVERITY` | a vulnerability is at or above `SEVERITY` (`none`, `low`, `medium`, `high`, `critical`, `unknown`) |
| `--fail-under-dependency N` | a dependency security score is below `N` |
| `--fail-on-deprecated` | a dependency is deprecated or inactive upstream |
| `--fail-on-stale LEVEL` | a dependency is `stale` or `abandoned` (`none`, `stale`, `abandoned`) |
| `--fail-on-outdated-days N` | an outdated dependency is more than `N` days behind |
| `--fail-on-wildcard` | a dependency uses `*` or `latest` |

`UNKNOWN` severities never trigger `--fail-on`; `none` and `unknown` both
disable the gate. Outdated dependencies with an unknown release lag cannot
prove a day threshold, so they do not fail it.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Audit completed and every enabled gate passed |
| `1` | A quality gate failed |
| `2` | Invalid command-line usage |

A repository without supported manifests is not an error: the audit exits `0`
with a notice.

## How it works

1. **Scan**: the directory tree is walked and supported manifests are parsed.
2. **Resolve**: direct dependencies are checked against PyPI and npm registries for the latest version, release dates, and deprecation status.
3. **Query**: vulnerabilities are looked up in bulk in the OSV database.
4. **Score**: a deterministic engine penalizes vulnerabilities, drift, staleness and hygiene issues, and aggregates a per-project score.
5. **Report**: findings are rendered in the terminal dashboard and exported in the requested formats.

Results are persisted in a local SQLite database to keep audit history.

See the [roadmap](docs/ROADMAP.md) for planned features; architecture and data-model diagrams live in [`docs/diagrams/`](docs/diagrams/).

## GitHub Actions

The repository ships a composite Action in `action.yml`.

```yaml
name: Dependency audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required to upload SARIF

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eralexfl/promeia@v1
        with:
          path: "."
          fail-under: "70"
          fail-on: "high"
          formats: "gh,sarif"
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to audit |
| `fail-under` | | Minimum project score |
| `fail-on` | | Minimum vulnerability severity |
| `fail-under-dependency` | | Minimum dependency security score |
| `fail-on-deprecated` | `false` | Fail on deprecated dependencies |
| `fail-on-stale` | | Minimum staleness level |
| `fail-on-outdated-days` | | Maximum release lag in days |
| `fail-on-wildcard` | `false` | Fail on unpinned specifiers |
| `formats` | `gh,sarif` | Comma-separated report formats |
| `sarif-file` | `promeia.sarif` | Path used for the SARIF upload |
| `output-dir` | `.` | Directory for file reports |
| `upload-sarif` | `true` | Upload SARIF to code scanning |
| `threads` | `4` | Worker threads |
| `version` | | pip version specifier, e.g. `==0.1.0` |
| `python-version` | `3.11` | Python version |

### Outputs

| Output | Description |
| --- | --- |
| `score` | Lowest project score |
| `vulnerabilities` | Total vulnerabilities found |
| `gate` | `pass` or `fail` |
| `exit-code` | Raw audit exit code |

### Notes

- GitHub accepts at most 10 warnings and 10 errors per step. Promeia emits at
  most 10 of each; the rest are summarised in the Step Summary.
- The Action cannot grant permissions. The consuming workflow must declare
  `security-events: write` to upload SARIF.
- Pull requests from forks have a read-only token, so the SARIF upload is
  skipped there; the audit and the gate still run.
- Set `PROMEIA_DB_PATH` to keep the audit database outside the repository (the
  Action already points it at `runner.temp`).

If you prefer not to use the Action, run the CLI directly and upload the report
with `github/codeql-action/upload-sarif@v3` yourself.

## Configuration

| Variable | Description |
| --- | --- |
| `PROMEIA_DB_PATH` | Store the SQLite audit database somewhere other than the platform default |

## Development

```bash
git clone https://github.com/EralexFl/Promeia.git
cd Promeia
pip install -e ".[dev]"
pytest
```

## Contributing

Issues and pull requests are welcome. Check the [roadmap](docs/ROADMAP.md) for
planned milestones and open work.

## License

Released under the Apache License 2.0. See [LICENSE](LICENSE).