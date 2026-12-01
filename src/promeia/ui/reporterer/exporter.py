from __future__ import annotations
from promeia.models.database import Project, Dependency
from promeia.ui.loader import Loader
from promeia.ui.reporterer.md import generate_report as generate_markdown_report
from promeia.ui.reporterer.sarif import generate_report as generate_sarif_report
from promeia.ui.reporterer.json import generate_report as generate_json_report
from promeia.ui.reporterer.html import generate_report as generate_html_report

from pathlib import Path

FORMATS: dict[str,callable] = {
    "md": generate_markdown_report,
    "sarif": generate_sarif_report,
    "json": generate_json_report,
    "html": generate_html_report
}

VALID_FORMATS = ["md", "json", "html", "sarif", "all"]

def export_report(project: Project, dependencies: list[Dependency] | None = None, output: Path = Path("."), format: str = "md", verbose: bool = False):
    """Export the report to the specified format.
    
    Args:
        project: The project to export.
        dependencies: The dependencies of export. (optional)
        output_path: The path to export the report. (current directory)
        format: The format to export the report. (md)
    """

    loader = None
    
    if verbose:
        loader = Loader(title="Exporting report")
        loader.start()
    
    if format == None:
        format = "md"
    if format not in VALID_FORMATS:
        raise ValueError(f"Invalid format '{format}'. Valid options: {VALID_FORMATS}")
    
    if output is None:
        output = Path(".")
    else:
        output = Path(output)

    report = FORMATS[format](project, dependencies)

    output_dir = output
    output_dir.mkdir(parents=True, exist_ok=True)
  
    target_file = output_dir / f"{project.name}.{format}"
    target_file.write_text(report, encoding="utf-8")

    if verbose:
        loader.stop()