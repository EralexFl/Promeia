from __future__ import annotations
import os
import sys
from datetime import datetime
from pathlib import Path
from peewee import (
    SqliteDatabase,
    Model,
    CharField,
    DateTimeField,
    ForeignKeyField,
    BooleanField,
    IntegerField,
    FloatField,
    TextField,
)

DEFAULT_DATABASE_NAME = "promeia.db"

def get_database_path() -> Path:
    """
    Return the centralized path for the promeia database.
    Follows XDG standards on Linux (~/.local/share/promeia/),
    AppData on Windows, and Application Support on macOS.
    Supports PROMEIA_DB_PATH environment variable override.
    """
    if custom_path := os.getenv("PROMEIA_DB_PATH"):
        path = Path(custom_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    if sys.platform == "win32":
        base_dir = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "promeia"
    elif sys.platform == "darwin":
        base_dir = Path.home() / "Library" / "Application Support" / "promeia"
    else:
        xdg_data = os.getenv("XDG_DATA_HOME")
        base_dir = (Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")) / "promeia"

    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir / DEFAULT_DATABASE_NAME


db = SqliteDatabase(get_database_path())


class BaseModel(Model):
    class Meta:
        database = db


class Project(BaseModel):
    """Project metadata."""
    name = CharField(default="unknown")
    version = CharField(default="0.0.0")
    path = CharField()
    score = IntegerField(null=True, default=100)
    ecosystem = CharField(default="PyPI")
    manifest_path = CharField(default="")
    audit_date = CharField(default="")  # Date when audit was performed
    create_at = DateTimeField(default=datetime.now)


class Dependency(BaseModel):
    """Project dependencies."""
    project = ForeignKeyField(Project, backref="dependencies", on_delete="CASCADE")
    name = CharField()
    version_spec = CharField()
    resolved_version = CharField(null=True)
    dep_type = CharField(default="prod")

    # Audit fields
    latest_version = CharField(null=True)
    latest_update = CharField(null=True)
    current_update = CharField(null=True)
    lag_days = IntegerField(null=True)
    last_release_days = IntegerField(null=True)
    installed_age_days = IntegerField(null=True)
    is_outdated = BooleanField(default=False)
    is_deprecated = BooleanField(default=False)
    stale = CharField(null=True)
    has_vulnerabilities = BooleanField(default=False)
    security_score = IntegerField(null=True, default=100)
    score_breakdown = TextField(null=True)

    class Meta:
        indexes = (
            (('project', 'name'), False),
            (('project', 'has_vulnerabilities'), False),
            (('project', 'is_outdated'), False),
        )


class Vulnerability(BaseModel):
    """Security advisories linked to dependencies."""
    dependency = ForeignKeyField(Dependency, backref="vulnerabilities", on_delete="CASCADE")
    name = CharField(default="")
    version = CharField(default="*")
    osv_id = CharField(null=True)
    summary = TextField(null=True)
    details = TextField(null=True)
    severity = CharField(default="UNKNOWN")
    fixed_version = CharField(null=True)
    published_at = CharField(null=True)

    class Meta:
        indexes = (
            (('dependency', 'osv_id'), False),
            (('dependency', 'severity'), False),
        )


class CVSSAssessment(BaseModel):
    """CVSS vector assessments linked to a vulnerability."""
    vulnerability = ForeignKeyField(Vulnerability, backref="assessments", on_delete="CASCADE")
    type = CharField(null=True)
    vector = CharField(null=True)

    class Meta:
        indexes = (
            (('vulnerability', 'type'), False),
        )

def init_db(database_path: Path | str | None = None) -> None:
    """Create database tables if they do not exist and apply migrations."""
    if database_path:
        db.init(str(database_path))
    db.connect(reuse_if_open=True)
    db.create_tables([Project, Dependency, Vulnerability, CVSSAssessment], safe=True)