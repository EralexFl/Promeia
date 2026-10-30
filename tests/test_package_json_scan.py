from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from promeia.core.parsers.package_json import parse_package_json
from promeia.core.scanner import scan_project


class TestPackageJsonScan(unittest.TestCase):
    def test_parse_package_json(self):
        sample_package = {
            "name": "sample-node-app",
            "version": "1.2.3",
            "dependencies": {
                "express": "^4.18.2",
                "dotenv": "~16.0.3",
            },
            "devDependencies": {
                "jest": "^29.5.0",
                "typescript": "^5.0.0",
            },
            "peerDependencies": {
                "react": ">=18.0.0",
            },
            "optionalDependencies": {
                "fsevents": "^2.3.2",
            },
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "package.json"
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(sample_package, f)

            project, dependencies = parse_package_json(file_path)

            self.assertEqual(project.name, "sample-node-app")
            self.assertEqual(project.version, "1.2.3")
            self.assertEqual(project.ecosystem, "npm")

            # Check dependency types
            dep_dict = {d.name: (d.version_spec, d.dep_type) for d in dependencies}
            self.assertEqual(dep_dict["express"], ("^4.18.2", "prod"))
            self.assertEqual(dep_dict["dotenv"], ("~16.0.3", "prod"))
            self.assertEqual(dep_dict["jest"], ("^29.5.0", "dev"))
            self.assertEqual(dep_dict["typescript"], ("^5.0.0", "dev"))
            self.assertEqual(dep_dict["react"], (">=18.0.0", "peer"))
            self.assertEqual(dep_dict["fsevents"], ("^2.3.2", "optional"))

    def test_scan_project_with_package_json(self):
        sample_package = {
            "name": "my-express-server",
            "version": "0.1.0",
            "dependencies": {
                "express": "^4.18.0",
            },
        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            file_path = tmp_path / "package.json"
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(sample_package, f)

            results = scan_project(tmp_path, verbose=False)
            self.assertEqual(len(results), 1)

            project, dependencies = results[0]
            self.assertEqual(project.name, "my-express-server")
            self.assertEqual(project.ecosystem, "npm")
            self.assertEqual(len(dependencies), 1)
            self.assertEqual(dependencies[0].name, "express")


if __name__ == "__main__":
    unittest.main()
