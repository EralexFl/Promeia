from __future__ import annotations
from promeia.models.database import Dependency, db
from promeia.models import Vulnerability
from promeia.models.packages import PackageMetadata, PackageVulnerability
from promeia.core.concurrency import run_parallel
from promeia.core.api.npm import get_package_metadata as get_npm_package_metadata
from promeia.core.api.pypi import get_package_metadata as get_pypi_package_metadata

ECOSYSTEMS: dict[str,callable] = {
    "pypi": get_pypi_package_metadata,
    "npm": get_npm_package_metadata,
}

FIELDS_TO_UPDATE = [
    Dependency.resolved_version,
    Dependency.latest_version,
    Dependency.latest_update,
    Dependency.current_update,
    Dependency.lag_days,
    Dependency.last_release_days,
    Dependency.installed_age_days,
    Dependency.is_deprecated,
    Dependency.is_outdated,
]

def _check_dependence(dependency: Dependency, ecosystem: str):
    checker = ECOSYSTEMS[ecosystem.lower()]                                                       
    try:
        metadata: PackageMetadata = checker(dependency.name, dependency.version_spec)
    except Exception as exc:
        return PackageMetadata(name=dependency.name, current_version=dependency.version_spec, error=str(exc))

    if metadata.error:
        return metadata

    if metadata.current_version and not dependency.resolved_version:
        dependency.resolved_version = metadata.current_version

    dependency.latest_version = metadata.latest_version
    dependency.latest_update = metadata.latest_update
    dependency.current_update = metadata.current_update
    dependency.lag_days = metadata.lag_days
    dependency.last_release_days = metadata.last_release_days
    dependency.installed_age_days = metadata.installed_age_days
    dependency.is_deprecated = bool(metadata.is_deprecated)
    dependency.is_outdated = bool(metadata.is_outdated)

    return metadata

def check_dependences(dependencies: list[Dependency], ecosystem: str, save: bool = True, thread: int | None = None, verbose: bool = False) -> list[PackageMetadata]:
    """Check dependeces in parallel."""
    eco = ecosystem.lower()
    if eco not in ECOSYSTEMS:
        raise ValueError(f"Unsupported ecosystem '{ecosystem}'. Supported: {list(ECOSYSTEMS.keys())}")
    
    results = run_parallel(dependencies, worker=lambda dep: _check_dependence(dep, ecosystem), thread=thread, verbose=verbose, task_name=f'{ecosystem} Dependency Checker')
    
    if save:
        for dep in dependencies:
            if getattr(dep, "id", None) is None and getattr(dep, "project", None) is not None:
                found = Dependency.get_or_none((Dependency.project == dep.project) & (Dependency.name == dep.name))
                if found:
                    dep.id = found.id

        persisted_deps = [dep for dep in dependencies if getattr(dep, "id", None) is not None]
        if persisted_deps:
            with db.atomic():
                Dependency.bulk_update(persisted_deps, fields=FIELDS_TO_UPDATE, batch_size=50)

    return results