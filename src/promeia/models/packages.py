from __future__ import annotations
from dataclasses import dataclass
from enum import Enum

class DependencyType(str, Enum):
    PROD = "prod"
    DEV = "dev"
    PEER = "peer"
    OPTIONAL = "optional"

    def __str__(self) -> str:
        return (self.value).upper()

@dataclass
class ScorePenalty:
    """Represents a discrete security score deduction applied to a dependency."""
    code: str
    deduction: int
    reason: str | None = None


@dataclass
class PackageMetadata:
    """Metadata from package registry (PyPI, npm)."""
    name: str
    current_version: str | None = None
    latest_version: str | None = None
    latest_update: str | None = None
    current_update: str | None = None
    lag_days: int | None = None
    last_release_days: int | None = None
    installed_age_days: int | None = None
    is_deprecated: bool = False
    is_outdated: bool = False
    summary: str | None = None
    error: str | None = None

    @property
    def lastest_version(self) -> str | None:
        """Backwards compatibility alias for latest_version."""
        return self.latest_version

    @lastest_version.setter
    def lastest_version(self, value: str | None) -> None:
        self.latest_version = value

    @property
    def last_update(self) -> str | None:
        """Backwards compatibility alias for latest_update."""
        return self.latest_update

    @last_update.setter
    def last_update(self, value: str | None) -> None:
        self.latest_update = value


@dataclass
class CVSSAssessment:
    """CVSS assessment vector and scoring."""
    type: str | None = None
    vector: str | None = None


@dataclass
class PackageVulnerability:
    """Vulnerability advisory of a package from OSV matching the database entity."""
    name: str
    version: str | None = None
    osv_id: str | None = None
    summary: str | None = None
    details: str | None = None
    severity: str | None = "UNKNOWN"
    fixed_version: str | None = None
    published_at: str | None = None
    assessments: list[CVSSAssessment] | None = None

    @property
    def id(self) -> str | None:
        """Backwards compatibility alias for osv_id."""
        return self.osv_id

    @id.setter
    def id(self, value: str | None) -> None:
        self.osv_id = value

    @property
    def assassments(self) -> list[CVSSAssessment] | None:
        """Backwards compatibility alias for typo in earlier version."""
        return self.assessments

    @assassments.setter
    def assassments(self, value: list[CVSSAssessment] | None) -> None:
        self.assessments = value


# Backwards compatibility alias for plural naming
PackageVulnerabilities = PackageVulnerability