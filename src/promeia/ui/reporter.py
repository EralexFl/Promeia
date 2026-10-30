from __future__ import annotations
from datetime import datetime
from typing import Sequence
from packaging.version import parse as parse_version
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from promeia.models.database import Dependency, Project
from promeia.core.auditor.scorer import OUTDATED_THRESHOLDS
from promeia.ui.commons.functions import days_to_string

