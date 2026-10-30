from __future__ import annotations
import unittest
from unittest.mock import patch, MagicMock
from promeia.core.api.pypi import (
    clean_version_spec,
    get_package_raw,
    get_package_metadata,
)
from promeia.models.database import db, init_db, Project, Dependency, Vulnerability, CVSSAssessment
from promeia.models.packages import PackageMetadata


class TestPypiApi(unittest.TestCase):
    def test_clean_version_spec(self) -> None:
        self.assertEqual(clean_version_spec("^8.0.0"), "8.0.0")
        self.assertEqual(clean_version_spec("~=1.2.3"), "1.2.3")
        self.assertEqual(clean_version_spec(">=2.0.0,<3.0.0"), "2.0.0")
        self.assertEqual(clean_version_spec("==3.1.4"), "3.1.4")
        self.assertIsNone(clean_version_spec("*"))
        self.assertIsNone(clean_version_spec(""))
        self.assertIsNone(clean_version_spec(None))

    @patch("promeia.core.api.pypi.api.get")
    def test_get_package_raw_urls(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {"info": {"version": "1.0.0"}}

        get_package_raw("click")
        mock_get.assert_called_with("https://pypi.org/pypi/click/json")

    @patch("promeia.core.api.pypi.api.get")
    def test_get_package_metadata_outdated_and_lag(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "info": {
                "name": "example-pkg",
                "version": "2.0.0",
                "summary": "An example package",
                "yanked": False,
                "classifiers": ["Programming Language :: Python :: 3"],
            },
            "releases": {
                "1.0.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}],
                "2.0.0": [{"upload_time_iso_8601": "2022-01-01T00:00:00Z"}],
            },
        }

        meta = get_package_metadata("example-pkg", current_version="^1.0.0")
        self.assertEqual(meta.name, "example-pkg")
        self.assertEqual(meta.latest_version, "2.0.0")
        self.assertEqual(meta.current_version, "1.0.0")
        self.assertTrue(meta.is_outdated)
        self.assertFalse(meta.is_deprecated)
        self.assertEqual(meta.latest_update, "2022-01-01T00:00:00Z")
        self.assertEqual(meta.current_update, "2020-01-01T00:00:00Z")
        self.assertIsNotNone(meta.lag_days)
        # 2 years = 731 days (including leap year 2020)
        self.assertGreaterEqual(meta.lag_days or 0, 730)
        self.assertIsNotNone(meta.last_release_days)
        self.assertGreater(meta.last_release_days or 0, 0)
        self.assertIsNotNone(meta.installed_age_days)
        self.assertGreater(meta.installed_age_days or 0, meta.last_release_days or 0)

    @patch("promeia.core.api.pypi.api.get")
    def test_get_package_metadata_up_to_date(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "info": {
                "name": "fresh-pkg",
                "version": "1.5.0",
                "summary": "Up to date",
                "yanked": False,
                "classifiers": [],
            },
            "releases": {
                "1.5.0": [{"upload_time_iso_8601": "2024-05-10T12:00:00Z"}],
            },
        }

        meta = get_package_metadata("fresh-pkg", current_version="1.5.0")
        self.assertEqual(meta.latest_version, "1.5.0")
        self.assertFalse(meta.is_outdated)
        self.assertEqual(meta.lag_days, 0)

    @patch("promeia.core.api.pypi.api.get")
    def test_get_package_metadata_deprecated(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "info": {
                "name": "dead-pkg",
                "version": "0.1.0",
                "yanked": True,
                "classifiers": ["Development Status :: 7 - Inactive"],
            },
            "releases": {},
        }

        meta = get_package_metadata("dead-pkg")
        self.assertTrue(meta.is_deprecated)

    @patch("promeia.core.api.pypi.api.get")
    def test_get_package_metadata_not_found(self, mock_get: MagicMock) -> None:
        mock_get.return_value = None

        meta = get_package_metadata("non-existent-pkg")
        self.assertIsNotNone(meta.error)
        self.assertIsNone(meta.latest_version)


class TestDatabaseModels(unittest.TestCase):
    def setUp(self) -> None:
        init_db(":memory:")

    def tearDown(self) -> None:
        db.close()

    def test_models_creation_and_relations(self) -> None:
        project = Project.create(
            name="test-project",
            version="1.0.0",
            path="/tmp/test",
            score=95,
            ecosystem="pypi",
        )

        dep = Dependency.create(
            project=project,
            name="click",
            version_spec="^8.0.0",
            resolved_version="8.0.0",
            latest_version="8.5.0",
            latest_update="2026-08-26T13:33:12Z",
            current_update="2021-05-11T20:45:59Z",
            lag_days=1932,
            is_outdated=True,
            security_score=85,
        )

        vuln = Vulnerability.create(
            dependency=dep,
            name="click",
            osv_id="GHSA-test-1234",
            summary="Test vulnerability",
            severity="HIGH",
            cvss_score=7.5,
            fixed_version="8.1.0",
        )

        # Test CVSSAssessment relation
        assessment = CVSSAssessment.create(
            vulnerability=vuln,
            type="CVSS_V3",
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        )

        self.assertEqual(project.score, 95)
        self.assertEqual(dep.project.name, "test-project")
        self.assertEqual(dep.lag_days, 1932)
        self.assertEqual(dep.vulnerabilities.count(), 1)
        self.assertEqual(list(dep.vulnerabilities)[0].name, "click")
        self.assertEqual(vuln.assessments.count(), 1)
        self.assertEqual(list(vuln.assessments)[0].type, "CVSS_V3")

    def test_package_vulnerability_dataclass_mapping(self) -> None:
        import json
        from dataclasses import asdict
        from promeia.models.packages import (
            PackageVulnerability,
            PackageVulnerabilities,
            ScorePenalty,
            CVSSAssessment as CVSSAssessmentDTO,
        )

        dto = PackageVulnerability(
            name="requests",
            osv_id="GHSA-9hjg-9r4m-mvj7",
            summary="Requests netrc leak",
            details="Detailed CVE explanation",
            severity="MODERATE",
            fixed_version="2.32.4",
            published_at="2025-06-09T19:06:08Z",
            assessments=[
                CVSSAssessmentDTO(type="CVSS_V3", vector="CVSS:3.1/AV:N/AC:H/..."),
            ],
        )

        # Check aliases
        self.assertEqual(dto.id, "GHSA-9hjg-9r4m-mvj7")
        self.assertIs(PackageVulnerability, PackageVulnerabilities)

        # Test ScorePenalty serialization into Dependency.score_breakdown
        penalties = [
            ScorePenalty(code="DRIFT_MAJOR", deduction=20, reason="Behind by major version"),
            ScorePenalty(code="STALE", deduction=15, reason="Old version"),
        ]
        breakdown_json = json.dumps([asdict(p) for p in penalties])

        project = Project.create(name="demo", path="/tmp/demo", score=65)
        dep = Dependency.create(
            project=project,
            name="requests",
            version_spec="^2.20.0",
            security_score=65,
            score_breakdown=breakdown_json,
        )

        # Test deserialization
        stored_penalties = [ScorePenalty(**item) for item in json.loads(dep.score_breakdown)]
        self.assertEqual(len(stored_penalties), 2)
        self.assertEqual(stored_penalties[0].code, "DRIFT_MAJOR")
        self.assertEqual(stored_penalties[0].deduction, 20)

        # Verify mapping directly into Peewee Vulnerability model
        vuln_record = Vulnerability.create(
            dependency=dep,
            name=dto.name,
            osv_id=dto.osv_id,
            summary=dto.summary,
            details=dto.details,
            severity=dto.severity,
            fixed_version=dto.fixed_version,
            published_at=dto.published_at,
        )
        self.assertEqual(vuln_record.name, "requests")
        self.assertEqual(vuln_record.osv_id, "GHSA-9hjg-9r4m-mvj7")
        self.assertEqual(vuln_record.fixed_version, "2.32.4")

        # Map CVSSAssessment DTOs to CVSSAssessment Peewee rows
        if dto.assessments:
            for assess_dto in dto.assessments:
                CVSSAssessment.create(
                    vulnerability=vuln_record,
                    type=assess_dto.type,
                    vector=assess_dto.vector,
                )
        self.assertEqual(vuln_record.assessments.count(), 1)


if __name__ == "__main__":
    unittest.main()
