from __future__ import annotations
import click
from pathlib import Path
from promeia.commands.audit import audit_command

# Click preserves the line breaks and alignment of a paragraph that starts
# with a backspace character instead of rewrapping it.
NO_WRAP = chr(8)

HELP_MAIN = f"""
Promeia audits project dependencies for vulnerabilities, outdated, deprecated,
stale and unpinned packages.

{NO_WRAP}
Exit codes: 0 pass, 1 gate failed, 2 invalid usage.
Environment: PROMEIA_DB_PATH overrides the SQLite database location.

{NO_WRAP}
Examples:
  promeia audit .
  promeia audit . -f md -f sarif -o reports
"""

HELP_AUDIT = f"""
Audit every supported project under PATH (default: current directory).

Scans for pyproject.toml, package.json and requirements.txt, checks direct
dependencies against PyPI/npm and OSV, and reports findings.

Quality gates are opt-in. 'none'/'unknown' disable --fail-on; 'none' disables
--fail-on-stale. Scores fail below the threshold, severities at or above it.

Reports: -f/--format is repeatable; 'all' expands to md, json, html and sarif;
'gh' publishes to GitHub Actions (prints Markdown elsewhere). Reports go to
-o/--output (default: .); -o without -f writes Markdown.

{NO_WRAP}
Exit codes: 0 pass, 1 gate failed, 2 invalid usage.
Environment: PROMEIA_DB_PATH overrides the SQLite database location.

{NO_WRAP}
Examples:
  promeia audit .
  promeia audit ./service --fail-on high --fail-under 70
  promeia audit . -f md -f sarif -o reports
"""

FORMAT_CHOICES = ["md", "json", "html", "sarif", "gh", "all"]
SEVERITY_CHOICES = ["none", "low", "medium", "high", "critical", "unknown"]
STALE_CHOICES = ["none", "stale", "abandoned"]


@click.group(context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100}, help=HELP_MAIN)
@click.version_option(None, "-v", "--version", package_name="promeia-audit", message="%(prog)s version %(version)s")
def cli():
    pass


@cli.command("audit", help=HELP_AUDIT, short_help="Audit every supported project under PATH.")
@click.option("-v", "--verbose", is_flag=True, help="Show progress details.")
@click.option("-t", "--thread", "--threads", "thread", type=int, help="Worker threads (default: 1; max: CPU count).")
@click.option("-o", "--output", type=Path, help="Report directory (default: .).")
@click.option("-f", "--format", "formats", multiple=True, type=click.Choice(FORMAT_CHOICES, case_sensitive=False), help="Report format; repeatable. 'all' expands to md, json, html, sarif; 'gh' publishes to GitHub Actions.")
@click.option("--fail-under", type=click.IntRange(0, 100), help="Fail if a project score is below N (0-100).")
@click.option("--fail-on", type=click.Choice(SEVERITY_CHOICES, case_sensitive=False), help="Fail on vulnerabilities at or above SEVERITY; 'none'/'unknown' disable.")
@click.option("--fail-under-dependency", type=click.IntRange(0, 100), help="Fail if a dependency score is below N (0-100).")
@click.option("--fail-on-deprecated", is_flag=True, help="Fail on deprecated or inactive dependencies.")
@click.option("--fail-on-stale", type=click.Choice(STALE_CHOICES, case_sensitive=False), help="Fail on dependencies at or above LEVEL; 'none' disables.")
@click.option("--fail-on-outdated-days", type=click.IntRange(min=0), help="Fail if an outdated dependency is more than N days behind.")
@click.option("--fail-on-wildcard", is_flag=True, help="Fail on '*' or 'latest' specifiers.")
@click.option("--no-dashboard", is_flag=True, help="Skip the terminal dashboard.")
@click.option("--no-header", is_flag=True, help="Hide report headers in output.")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path))
@click.pass_context
def audit(ctx: click.Context, path: Path, **kwargs) -> None:
    try:
        exit_code = audit_command(path, **kwargs)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc
    ctx.exit(exit_code)


if __name__ == "__main__":
    cli()
