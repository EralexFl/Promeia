from __future__ import annotations
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib

from pathlib import Path
from promeia.models.database import Project, Dependency
from promeia.models.packages import DependencyType

DEP_PATTERN = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*(.*)$")


def _map_group_to_dep_type(group_name: str) -> DependencyType:
    """Map pyproject optional group names to standardized DependencyType."""
    normalized = group_name.lower().strip()
    if normalized in ("dev", "test", "tests", "testing", "development", "lint", "typing", "build"):
        return DependencyType.DEV
    return DependencyType.OPTIONAL


def parse_dependency_spec(raw_dep: str) -> tuple[str, str]:
    """
    Parse a dependency specifier into (name, version_spec).
    Gracefully handles PEP 508 strings without external packaging dependency.
    """
    clean_dep = raw_dep.split(";")[0].strip()
    match = DEP_PATTERN.match(clean_dep)
    if match:
        name, spec = match.groups()
        return name.strip(), spec.strip() or "*"
    return clean_dep, "*"


def parse_pyproject(file_path: Path) -> tuple[Project, list[Dependency]]:
    """
    Parse a pyproject.toml file and instantiate Project and Dependency models in memory.
    """
    with open(file_path, "rb") as f:
        data = tomllib.load(f)

    project_section = data.get("project", {})
    poetry_section = data.get("tool", {}).get("poetry", {})

    project_name = project_section.get("name") or poetry_section.get("name") or "unknown"
    project_version = project_section.get("version") or poetry_section.get("version") or "0.0.0"

    project = Project(
        name=project_name,
        version=project_version,
        path=str(file_path.parent.resolve()),
        manifest_path=str(file_path.resolve()),
        ecosystem="pypi",
    )

    dependencies: list[Dependency] = []

    # 1. Main production dependencies (PEP 621)
    for raw_dep in project_section.get("dependencies", []):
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

    # 2. Optional and development dependencies (PEP 621)
    optional_groups = project_section.get("optional-dependencies", {})
    for group_name, group_deps in optional_groups.items():
        mapped_type = _map_group_to_dep_type(group_name)
        for raw_dep in group_deps:
            name, spec = parse_dependency_spec(raw_dep)
            if name:
                dependencies.append(
                    Dependency(
                        project=project,
                        name=name,
                        version_spec=spec,
                        dep_type=mapped_type,
                    )
                )

    # 3. Poetry legacy fallback
    if not dependencies and "dependencies" in poetry_section:
        for dep_name, dep_spec in poetry_section["dependencies"].items():
            if dep_name.lower() == "python":
                continue
            dependencies.append(
                Dependency(
                    project=project,
                    name=dep_name,
                    version_spec=str(dep_spec) if isinstance(dep_spec, str) else "*",
                    dep_type=DependencyType.PROD,
                )
            )

    return project, dependencies
