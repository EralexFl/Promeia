from __future__ import annotations
from dataclasses import dataclass
from typing import Literal

SEVERITY_ORDER: dict[str, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

@dataclass(frozen=True)
class PolicyViolation:
    project: str
    kind: Literal[
        "score",
        "security-score",
        "vulnerability",
        "deprecated",
        "stale",
        "outdated",
        "wildcard",
    ]
    detail: str

@dataclass(frozen=True)
class PolicyResult:
    exit_code: int
    violations: tuple[PolicyViolation, ...] = ()