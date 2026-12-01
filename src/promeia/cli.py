from __future__ import annotations
from pathlib import Path
import click
from promeia.commands.audit import audit_command


HELP_MAIN = """
Promeia - Dependency audit for your projects
"""

HELP_AUDIT = """
Full audit from target directory.
"""


@click.group(context_settings={"help_option_names": ["-h", "--help"]}, help=HELP_MAIN)
@click.version_option(package_name="promeia", message="%(prog)s version %(version)s")
def cli():
    pass

@cli.command("audit", help=HELP_AUDIT, epilog="Example: promeia audit [path]")
@click.option("-v", "--verbose", is_flag=True, help="Enable verbose process output.")
@click.option("-t", "--thread", type=int, help="Number of worker threads.")
@click.option("-o", "--output", type=Path, help="Output file.")
@click.option("-f", "--format", type=str, help="Output format.")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path))
def audit(path: Path, **kwargs) -> None:
    audit_command(path, **kwargs)

if __name__ == "__main__":
    cli()
