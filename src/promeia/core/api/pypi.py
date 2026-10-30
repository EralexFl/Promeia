from __future__ import annotations
import logging
import urllib.parse
from datetime import datetime, timezone
from typing import Any
from promeia.core.api.client import ApiClient
from promeia.models.packages import PackageMetadata
from promeia.core.api.utils import clean_version_spec

logger = logging.getLogger(__name__)
api = ApiClient()

PYPI_URL = "https://pypi.org/pypi/{package_name}/json"


def get_package_raw(package_name: str) -> dict[str, Any] | None:
    """Fetch raw JSON payload for a package from PyPI."""
    clean_name = urllib.parse.quote(package_name.strip())
    url = PYPI_URL.format(package_name=clean_name)
    return api.get(url)


def get_package_info(package_name: str) -> dict[str, Any] | None:
    """
    Compatibility function returning raw JSON dictionary for package.
    """
    return get_package_raw(package_name)


def get_package_metadata(package_name: str, current_version: str | None = None) -> PackageMetadata:
    """
    Fetch structured package metadata from PyPI.
    Queries the pure package endpoint to discover the latest upstream version,
    deprecation/yanked status, release timestamps, and lag between installed and latest version.
    """
    data = get_package_raw(package_name)
    if not data:
        logger.warning("Package not found on PyPI: %s", package_name)
        return PackageMetadata(name=package_name, error="Package not found on PyPI")

    info = data.get("info", {})
    latest_version = info.get("version")
    summary = info.get("summary")

    # Deprecation & yanked status
    is_yanked = bool(info.get("yanked", False))
    classifiers: list[str] = info.get("classifiers", [])
    is_deprecated = is_yanked or any("Development Status :: 7 - Inactive" in c for c in classifiers)

    releases: dict[str, list[dict[str, Any]]] = data.get("releases", {})
    now = datetime.now(timezone.utc)

    # 1. Latest release timestamp & last_release_days
    latest_update: str | None = None
    latest_dt: datetime | None = None
    last_release_days: int | None = None
    if latest_version and latest_version in releases and releases[latest_version]:
        files = releases[latest_version]
        latest_update = files[0].get("upload_time_iso_8601") or files[0].get("upload_time")
        if latest_update:
            try:
                latest_dt = datetime.fromisoformat(latest_update.replace("Z", "+00:00"))
                if latest_dt.tzinfo is None:
                    latest_dt = latest_dt.replace(tzinfo=timezone.utc)
                last_release_days = max(0, (now - latest_dt).days)
            except ValueError:
                pass

    # 2. Installed version timestamp, lag days & installed_age_days
    base_current_ver = clean_version_spec(current_version)
    current_update: str | None = None
    lag_days: int | None = None
    installed_age_days: int | None = None
    is_outdated = False

    if base_current_ver:
        if latest_version and base_current_ver != latest_version:
            is_outdated = True

        if base_current_ver in releases and releases[base_current_ver]:
            files = releases[base_current_ver]
            current_update = files[0].get("upload_time_iso_8601") or files[0].get("upload_time")
            if current_update:
                try:
                    current_dt = datetime.fromisoformat(current_update.replace("Z", "+00:00"))
                    if current_dt.tzinfo is None:
                        current_dt = current_dt.replace(tzinfo=timezone.utc)
                    installed_age_days = max(0, (now - current_dt).days)
                    if latest_dt:
                        lag_days = max(0, (latest_dt - current_dt).days)
                except ValueError:
                    pass

    return PackageMetadata(
        name=package_name,
        latest_version=latest_version,
        current_version=base_current_ver,
        latest_update=latest_update,
        current_update=current_update,
        lag_days=lag_days,
        last_release_days=last_release_days,
        installed_age_days=installed_age_days,
        is_deprecated=is_deprecated,
        is_outdated=is_outdated,
        summary=summary,
    )