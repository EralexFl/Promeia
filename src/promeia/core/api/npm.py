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

NPM_URL = "https://registry.npmjs.org/{package_name}"

def get_package_raw(package_name: str) -> dict[str, Any] | None:
    clean_name = urllib.parse.quote(package_name.strip(), safe="@")
    url = NPM_URL.format(package_name=clean_name)
    return api.get(url)

def get_package_info(package_name: str) -> dict[str, Any] | None:
    """
    Compatibility function returning raw JSON dictionary for package.
    """
    return get_package_raw(package_name)

def get_package_metadata(package_name: str, current_version: str | None = None) -> PackageMetadata:
    """
    Fetch structured package metadata from npm registry.
    Queries the registry to LAG_THRESHOLDS = (                                                                                                                                                                 
        (365, 25, "over 1 year"),                                                                                                                                                      
        (180, 15, "over 6 months"),                                                                                                                                                    
        (60, 5, "over 2 months"),                                                                                                                                                      
    )     discover the latest upstream version,
    deprecation status, release timestamps, and lag between installed and latest version.
    """
    data = get_package_raw(package_name)
    if not data:
        logger.warning("Package not found on npm: %s", package_name)
        return PackageMetadata(name=package_name, error="Package not found on npm")

    dist_tags = data.get("dist-tags", {})
    latest_version = dist_tags.get("latest")
    summary = data.get("description")

    versions = data.get("versions", {})
    latest_version_data = versions.get(latest_version, {}) if latest_version else {}
    is_deprecated = bool(data.get("deprecated") or latest_version_data.get("deprecated"))

    time_dict: dict[str, str] = data.get("time", {})
    now = datetime.now(timezone.utc)

    # 1. Latest release timestamp & last_release_days
    latest_update = time_dict.get(latest_version) if latest_version else None
    latest_dt: datetime | None = None
    last_release_days: int | None = None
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

        current_update = time_dict.get(base_current_ver)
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

        if versions.get(base_current_ver, {}).get("deprecated"):
            is_deprecated = True

    return PackageMetadata(
        name=package_name,
        current_version=base_current_ver,
        latest_version=latest_version,
        latest_update=latest_update,
        current_update=current_update,
        lag_days=lag_days,
        last_release_days=last_release_days,
        installed_age_days=installed_age_days,
        is_deprecated=is_deprecated,
        is_outdated=is_outdated,
        summary=summary,
    )