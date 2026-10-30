from __future__ import annotations
from pathlib import Path
from promeia.models.database import init_db, Project, Dependency
from promeia.core.parsers.pyproject import parse_pyproject
from promeia.core.parsers.package_json import parse_package_json
from promeia.core.parsers.requeriments_txt import parse_requirements_txt
from promeia.ui.loader import Loader

SUPPORT_FILES = [
    "pyproject.toml",
    "package.json",
    "requirements.txt",
]


def scan_project(dir_path: Path, verbose: bool = False) -> list[tuple[Project, list[Dependency]]]:
    """
    Scan target directory for supported dependency manifests and register findings.
    """
    init_db()
    file_found = False
    results: list[tuple[Project, list[Dependency]]] = []
    project = None
    dependencies = []

    loader = Loader("Scanning") if verbose else None
    if loader:
        loader.start()
        loader.update("Searching dependencies file")

    try:
        for file_name in SUPPORT_FILES:
            file_path = dir_path / file_name

            if not file_path.is_file():
                continue

            file_found = True
            if loader:
                loader.ok(f"File found: {file_name}")
                loader.update(f"Analyzing {file_name}")

            match file_name:
                case "pyproject.toml":
                    if loader:
                        loader.update("Analyzing pyproject.toml")

                    project, dependencies = parse_pyproject(file_path)
                    project.save()
                    Dependency.bulk_create(dependencies)
                    results.append((project, dependencies))

                case "package.json":
                    if loader:
                        loader.update("Analyzing package.json")

                    project, dependencies = parse_package_json(file_path)
                    project.save()
                    Dependency.bulk_create(dependencies)
                    results.append((project, dependencies))

                case "requirements.txt":
                    if loader:
                        loader.update("Analyzing requirements.txt")

                    project, dependencies = parse_requirements_txt(file_path)
                    project.save()
                    Dependency.bulk_create(dependencies)
                    results.append((project, dependencies))

               
        if loader:     
            if not file_found:
                loader.fail("No dependencies file found")
            elif file_found and project:
                loader.ok(
                    f"Project [bold cyan]{project.name} v{project.version}[/bold cyan]: "
                    f"{len(dependencies)} dependencies registered"
                )
            
    finally:
        if loader:
            loader.stop()

    return results
