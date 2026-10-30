from __future__ import annotations
import unittest
from unittest.mock import patch, MagicMock
from promeia.core.api.npm import (
    get_package_raw,
    get_package_metadata,
)
from promeia.models.packages import PackageMetadata
from promeia.core.api.utils import clean_version_spec


class TestNpmApi(unittest.TestCase):
    def test_clean_version_spec_npm_ranges(self) -> None:
        self.assertEqual(clean_version_spec("^18.2.0"), "18.2.0")
        self.assertEqual(clean_version_spec("~1.2.3"), "1.2.3")
        self.assertEqual(clean_version_spec(">=1.0.0 <2.0.0"), "1.0.0")
        self.assertEqual(clean_version_spec("1.0.0 - 2.0.0"), "1.0.0")
        self.assertEqual(clean_version_spec("^1.0.0 || ^2.0.0"), "1.0.0")
        self.assertEqual(clean_version_spec("v2.1.0"), "2.1.0")
        self.assertIsNone(clean_version_spec("*"))
        self.assertIsNone(clean_version_spec(""))
        self.assertIsNone(clean_version_spec("latest"))
        self.assertIsNone(clean_version_spec(None))

    @patch("promeia.core.api.npm.api.get")
    def test_get_package_raw_urls(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {"dist-tags": {"latest": "1.0.0"}}

        get_package_raw("express")
        mock_get.assert_called_with("https://registry.npmjs.org/express")

        get_package_raw("@angular/core")
        mock_get.assert_called_with("https://registry.npmjs.org/@angular%2Fcore")

    @patch("promeia.core.api.npm.api.get")
    def test_get_package_metadata_outdated_and_lag(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "name": "example-pkg",
            "description": "An example package",
            "dist-tags": {"latest": "2.0.0"},
            "time": {
                "1.0.0": "2020-01-01T00:00:00Z",
                "2.0.0": "2022-01-01T00:00:00Z",
            },
            "versions": {
                "1.0.0": {},
                "2.0.0": {},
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
        self.assertGreaterEqual(meta.lag_days or 0, 730)
        self.assertIsNotNone(meta.last_release_days)
        self.assertGreater(meta.last_release_days or 0, 0)
        self.assertIsNotNone(meta.installed_age_days)
        self.assertGreater(meta.installed_age_days or 0, meta.last_release_days or 0)
        self.assertEqual(meta.summary, "An example package")

    @patch("promeia.core.api.npm.api.get")
    def test_get_package_metadata_up_to_date(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "name": "fresh-pkg",
            "description": "Up to date",
            "dist-tags": {"latest": "1.5.0"},
            "time": {
                "1.5.0": "2024-05-10T12:00:00Z",
            },
            "versions": {
                "1.5.0": {},
            },
        }

        meta = get_package_metadata("fresh-pkg", current_version="1.5.0")
        self.assertEqual(meta.latest_version, "1.5.0")
        self.assertFalse(meta.is_outdated)
        self.assertEqual(meta.lag_days, 0)

    @patch("promeia.core.api.npm.api.get")
    def test_get_package_metadata_deprecated(self, mock_get: MagicMock) -> None:
        mock_get.return_value = {
            "name": "dead-pkg",
            "dist-tags": {"latest": "0.1.0"},
            "deprecated": "This package is no longer maintained",
            "time": {
                "0.1.0": "2021-01-01T00:00:00Z",
            },
            "versions": {
                "0.1.0": {},
            },
        }

        meta = get_package_metadata("dead-pkg")
        self.assertTrue(meta.is_deprecated)

    @patch("promeia.core.api.npm.api.get")
    def test_get_package_metadata_not_found(self, mock_get: MagicMock) -> None:
        mock_get.return_value = None

        meta = get_package_metadata("non-existent-pkg")
        self.assertIsNotNone(meta.error)
        self.assertIsNone(meta.latest_version)


if __name__ == "__main__":
    unittest.main()

