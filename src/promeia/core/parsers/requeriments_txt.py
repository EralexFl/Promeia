from __future__ import annotations
import re
from pathlib import Path
from promeia.models.database import Project, Dependency
from promeia.models.packages import DependencyType

DEP_PATTERN = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*(.*)$")


def parse_dependency_spec(raw_dep: str) -> tuple[str, str]:
    """
    Parse a dependency specifier into (name, version_spec).
    """
    clean_dep = raw_dep.split(";")[0].strip()
    match = DEP_PATTERN.match(clean_dep)
    if match:
        name, spec = match.groups()
        return name.strip(), spec.strip() or "*"
    return clean_dep, "*"


def parse_requirements_txt(file_path: Path) -> tuple[Project, list[Dependency]]:
    """
    Parse a requirements.txt file and instantiate Project and Dependency models in memory.
    """
    with open(file_path, "r", encoding="utf-8") as f:
        data = f.readlines()

    parent_dir = file_path.parent.resolve()
    project = Project(
        name=parent_dir.name,
        version="0.0.0",
        path=str(parent_dir),
        manifest_path=str(file_path.resolve()),
        ecosystem="pypi",
    )

    dependencies: list[Dependency] = []

    for raw_dep in data:
        raw_dep = raw_dep.strip()
        if not raw_dep or raw_dep.startswith("#"):
            continue
        name, spec = parse_dependency_spec(raw_dep)
        if name:
            dependencies.append(
                Dependency(
                    project=project,
                    name=name,
                    version_spec=spec,
                    dep_type=DependencyType.PROD,
                )
            )
    
    return project, dependencies
