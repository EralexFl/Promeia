from __future__ import annotations
import json
from pathlib import Path
from promeia.models.database import Project, Dependency
from promeia.models.packages import DependencyType

def parse_package_json(file_path: Path) -> tuple[Project, list[Dependency]]:
    """
    Parse a package.json file and instantiate Project and Dependency models in memory.
    """
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    project_name = data.get("name", "unknown")
    project_version = data.get("version", "0.0.0")

    project = Project(
        name=project_name,
        version=project_version,
        path=str(file_path.parent.resolve()),
        manifest_path=str(file_path.resolve()),
        ecosystem="npm",
    )

    dependencies: list[Dependency] = []

    # Map of dependency categories in package.json to dep_type
    dep_categories = {
        "dependencies": DependencyType.PROD,
        "devDependencies": DependencyType.DEV,
        "peerDependencies": DependencyType.PEER,
        "optionalDependencies": DependencyType.OPTIONAL,
    }

    for category, dep_type in dep_categories.items():
        category_deps = data.get(category, {})
        if isinstance(category_deps, dict):
            for dep_name, version_spec in category_deps.items():
                dependencies.append(
                    Dependency(
                        project=project,
                        name=dep_name.strip(),
                        version_spec=str(version_spec).strip() if version_spec else "*",
                        dep_type=dep_type,
                    )
                )

    return project, dependencies
