from __future__ import annotations
import unittest
from pathlib import Path
from promeia.core.parsers.pyproject import parse_pyproject, parse_dependency_spec
from promeia.core.scanner import scan_project
from promeia.models.database import Project, Dependency
from promeia.models.packages import DependencyType
from promeia.ui.loader import Loader


class TestPyProjectScan(unittest.TestCase):
    def test_parse_dependency_spec(self):
        name, spec = parse_dependency_spec("click>=8.0.0")
        self.assertEqual(name, "click")
        self.assertEqual(spec, ">=8.0.0")

        name_simple, spec_simple = parse_dependency_spec("rich")
        self.assertEqual(name_simple, "rich")
        self.assertEqual(spec_simple, "*")

        name_marker, spec_marker = parse_dependency_spec("pytest>=7.0; python_version >= '3.10'")
        self.assertEqual(name_marker, "pytest")
        self.assertEqual(spec_marker, ">=7.0")

    def test_parse_pyproject(self):
        pyproject_path = Path("pyproject.toml")
        project, dependencies = parse_pyproject(pyproject_path)

        self.assertEqual(project.name, "promeia")
        self.assertEqual(project.version, "0.1.0")
        self.assertEqual(project.ecosystem, "pypi")

        dep_map = {d.name: d.dep_type for d in dependencies}
        self.assertEqual(dep_map["click"], DependencyType.PROD)
        self.assertEqual(dep_map["pytest"], DependencyType.DEV)

    def test_scan_project(self):
        results = scan_project(Path("."), verbose=False)
        self.assertTrue(len(results) > 0)
        project, dependencies = results[0]
        self.assertEqual(project.name, "promeia")
        self.assertTrue(len(dependencies) >= 8)

    def test_loader_context_manager(self):
        with Loader("Test loader") as loader:
            loader.update("Updating...")
            loader.ok("Success")
        self.assertIsNotNone(loader)

    def test_centralized_database_path(self):
        from promeia.models.database import get_database_path, DEFAULT_DATABASE_NAME
        db_path = get_database_path()
        self.assertTrue(str(db_path).endswith(DEFAULT_DATABASE_NAME))
        # Ensure it is not in the project directory
        self.assertNotEqual(db_path.parent, Path(".").resolve())


if __name__ == "__main__":
    unittest.main()
