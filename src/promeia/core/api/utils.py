from __future__ import annotations

def clean_version_spec(version_spec: str | None) -> str | None:
    """
    Clean SemVer prefix operators (^, ~, >=, <=, ==, !=, <, >) to extract base version.
    Handles compound version specs (e.g. '>=1.0.0,<2.0.0' -> '1.0.0').
    Returns None for wildcard '*' or empty strings.
    """
    if not version_spec:
        return None
    cleaned = version_spec.strip()
    if cleaned in ("*", "", "latest"):
        return None

    # Handle comma-separated specifiers (take the first constraint)
    first_part = cleaned.split("||")[0].split(" - ")[0].split(",")[0].split(" ")[0].strip()
    # Strip operators and whitespace
    base = first_part.lstrip("^~=><! v")
    return base.strip() if base else None