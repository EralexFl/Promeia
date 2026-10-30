# Promeia - AI Agent Guidelines

## 1. Project Mission & Context
Promeia is a CLI and automation tool dedicated to **dependency auditing** across software projects and package ecosystems (such as Python `pyproject.toml` / `requirements.txt`, Node.js `package.json`, etc.).
Its core mission and features include:
- Scanning project directory trees to detect dependency manifest and lock files.
- Inspecting direct and transitive dependencies.
- Auditing dependencies for deprecation, obsolescence / outdated versions, and known security vulnerabilities (CVEs).
- Persisting audit results and histories (using SQLite via Peewee ORM).
- Presenting user-friendly, structured reports in the terminal (using Rich).

## 2. Language Guidelines
- **English Only**: All source code identifiers (functions, classes, variables, constants, modules), docstrings, inline code comments, error messages, and git commits MUST be written in English.
- Avoid mixing Spanish and English in source code files.

## 3. Naming Conventions & Code Style
- **Functions and Methods**: Use `snake_case` (e.g., `scan_dependencies`, `audit_manifest`, `get_latest_version`).
- **Variables and Attributes**: Use `snake_case` (e.g., `manifest_path`, `is_outdated`, `dep_type`).
- **Classes**: Use `PascalCase` with an uppercase first letter for every word (e.g., `DependencyScanner`, `ProjectAudit`, `DependencyModel`).
- **Constants**: Use `UPPER_SNAKE_CASE` (e.g., `SUPPORTED_FILES`, `DEFAULT_DATABASE_NAME`).
- **Filenames**: Use `snake_case.py` for Python modules (e.g., `scan_file.py`, `dependency_service.py`).
- **PEP 8**: Adhere strictly to PEP 8 standards with 4-space indentation.

## 4. Architecture & Engineering Practices
- **Type Annotations**: Provide explicit type hints using Python standard typing (e.g., `Path`, `str`, `int`, `list[str]`, `dict[str, Any]`, `Optional[str]`).
- **Dependencies & Libraries**:
  - CLI interface: `click`
  - Database ORM: `peewee`
  - Terminal formatting: `rich`
  - Testing framework: `pytest`
- **Error Handling**: Gracefully handle missing files, parsing errors, unreadable paths, and network issues.
- **Testing**: Maintain test coverage under `tests/` using `pytest`. Test file names must follow the `test_*.py` pattern.
