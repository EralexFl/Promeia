from __future__ import annotations

from pathlib import Path

from promeia.models.database import Dependency, Project
from promeia.ui.loader import Loader
from promeia.ui.reporterer.html import generate_report as generate_html_report
from promeia.ui.reporterer.json import generate_report as generate_json_report
from promeia.ui.reporterer.md import generate_report as generate_markdown_report
from promeia.ui.reporterer.sarif import generate_report as generate_sarif_report

FORMATS: dict[str, callable] = {
    "md": generate_markdown_report,
    "sarif": generate_sarif_report,
    "json": generate_json_report,
    "html": generate_html_report,
}

FILE_FORMATS = ("md", "json", "html", "sarif")
VALID_FORMATS = (*FILE_FORMATS, "gh", "all")


def resolve_formats(formats: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Expand ``all`` and validate a format selection, preserving order."""
    if formats is None:
        return []
    if isinstance(formats, str):
        formats = [formats]

    resolved: list[str] = []
    for value in formats:
        if not value:
            continue
        normalized = value.strip().lower()
        if normalized not in VALID_FORMATS:
            raise ValueError(
                f"Invalid format '{value}'. Valid options: {', '.join(VALID_FORMATS)}."
            )
        if normalized == "all":
            for file_format in FILE_FORMATS:
                if file_format not in resolved:
                    resolved.append(file_format)
        elif normalized not in resolved:
            resolved.append(normalized)

    return resolved


def export_report(
    project: Project,
    dependencies: list[Dependency] | None = None,
    output: Path = Path("."),
    format: str | list[str] | tuple[str, ...] = "md",
    verbose: bool = False,
) -> list[Path]:
    """Export the report to the specified format(s).

    ``gh`` is not a file format: it is published by
    :func:`promeia.ui.reporterer.github.publish`. ``all`` expands to every file
    format.
    """
    loader = None
    if verbose:
        loader = Loader(title="Exporting report")
        loader.start()

    try:
        formats = resolve_formats(format or "md")
        if "gh" in formats:
            raise ValueError("The 'gh' format cannot be written to a file; use its reporter.")
        if not formats:
            raise ValueError("No output format selected.")

        output_dir = Path(output) if output is not None else Path(".")
        output_dir.mkdir(parents=True, exist_ok=True)

        written: list[Path] = []
        for selected in formats:
            report = FORMATS[selected](project, dependencies)
            target_file = output_dir / f"{project.name}.{selected}"
            target_file.write_text(report, encoding="utf-8")
            written.append(target_file)

        return written
    finally:
        if loader:
            loader.stop()
