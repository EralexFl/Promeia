from __future__ import annotations
import json
from promeia.models.database import Project, Dependency, Vulnerability
from promeia.ui.reporterer.sarif import generate_report, SARIF_SCHEMA, SARIF_VERSION


def test_generate_sarif_empty_project():
    project = Project(
        name="test-project",
        ecosystem="PyPI",
        version="1.0.0",
        path="/test",
        manifest_path="/test/pyproject.toml",
    )
    raw_sarif = generate_report(project, dependencies=[])
    data = json.loads(raw_sarif)

    assert data["$schema"] == SARIF_SCHEMA
    assert data["version"] == SARIF_VERSION
    assert len(data["runs"]) == 1

    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "Promeia"
    assert run["tool"]["driver"]["rules"] == []
    assert run["results"] == []


def test_generate_sarif_with_vulnerabilities():
    project = Project(
        name="demo-app",
        ecosystem="PyPI",
        version="1.0.0",
        path="/demo",
        manifest_path="/demo/pyproject.toml",
    )

    dep_patched = Dependency(
        name="requests",
        version_spec="2.20.0",
        resolved_version="2.20.0",
        dep_type="prod",
    )
    vuln_patched = Vulnerability(
        dependency=dep_patched,
        osv_id="GHSA-j8r2-6x86-q33q",
        severity="HIGH",
        fixed_version="2.31.0",
        summary="Proxy header leak",
        details="Sensitive headers leak to proxy",
    )
    dep_patched.vulnerabilities = [vuln_patched]

    dep_unpatched = Dependency(
        name="legacy-lib",
        version_spec="1.0.0",
        resolved_version="1.0.0",
        dep_type="prod",
    )
    vuln_unpatched = Vulnerability(
        dependency=dep_unpatched,
        osv_id="GHSA-unpatched-001",
        severity="LOW",
        fixed_version=None,
        summary="Low risk info disclosure",
        details="Minor advisory with no patch released",
    )
    dep_unpatched.vulnerabilities = [vuln_unpatched]

    raw_sarif = generate_report(project, dependencies=[dep_patched, dep_unpatched])
    data = json.loads(raw_sarif)
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    assert len(rules) == 2
    assert len(results) == 2

    # Check patched result and rule
    res_patched = next(r for r in results if r["ruleId"] == "GHSA-j8r2-6x86-q33q")
    assert res_patched["message"]["text"].startswith("Vulnerability in 'requests'")
    assert "Fixed in 2.31.0." in res_patched["message"]["text"]
    assert res_patched["level"] == "error"

    rule_patched = next(r for r in rules if r["id"] == "GHSA-j8r2-6x86-q33q")
    assert "level" not in rule_patched
    assert rule_patched["defaultConfiguration"]["level"] == "error"
    assert rule_patched["properties"]["security-severity"] == "8.0"
    assert "- **Fixed Version:** `2.31.0`" in rule_patched["help"]["markdown"]

    # Check unpatched result and rule
    res_unpatched = next(r for r in results if r["ruleId"] == "GHSA-unpatched-001")
    assert "No patch available." in res_unpatched["message"]["text"]
    assert res_unpatched["level"] == "note"

    rule_unpatched = next(r for r in rules if r["id"] == "GHSA-unpatched-001")
    assert "- **Fixed Version:** `No patch available`" in rule_unpatched["help"]["markdown"]
    assert rule_unpatched["defaultConfiguration"]["level"] == "note"
    assert rule_unpatched["properties"]["security-severity"] == "2.5"


def test_generate_sarif_rule_deduplication():
    project = Project(
        name="multi-vuln-app",
        ecosystem="npm",
        version="2.0.0",
        path="/multi",
        manifest_path="/multi/package.json",
    )

    dep1 = Dependency(name="pkg-a", version_spec="1.0.0", resolved_version="1.0.0")
    vuln1 = Vulnerability(
        dependency=dep1,
        osv_id="GHSA-shared-advisory",
        severity="MEDIUM",
        fixed_version="1.1.0",
        summary="Shared parser flaw",
    )
    dep1.vulnerabilities = [vuln1]

    dep2 = Dependency(name="pkg-b", version_spec="2.0.0", resolved_version="2.0.0")
    vuln2 = Vulnerability(
        dependency=dep2,
        osv_id="GHSA-shared-advisory",
        severity="MEDIUM",
        fixed_version="1.1.0",
        summary="Shared parser flaw",
    )
    dep2.vulnerabilities = [vuln2]

    raw_sarif = generate_report(project, dependencies=[dep1, dep2])
    data = json.loads(raw_sarif)
    run = data["runs"][0]

    # Only 1 unique rule should exist for GHSA-shared-advisory
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["tool"]["driver"]["rules"][0]["id"] == "GHSA-shared-advisory"

    # Both results should reference ruleIndex 0
    assert len(run["results"]) == 2
    assert run["results"][0]["ruleIndex"] == 0
    assert run["results"][1]["ruleIndex"] == 0


def test_generate_sarif_with_stale_and_abandoned_dependencies():
    project = Project(
        name="legacy-project",
        ecosystem="npm",
        version="1.0.0",
        path="/legacy",
        manifest_path="/legacy/package.json",
    )

    dep_abandoned = Dependency(
        name="atob",
        version_spec="2.1.2",
        resolved_version="2.1.2",
        stale="ABANDONED",
        last_release_days=1500,
        latest_update="2018-08-18",
    )

    dep_stale = Dependency(
        name="cookie-parser",
        version_spec="1.4.4",
        resolved_version="1.4.4",
        stale="STALE",
        last_release_days=800,
        latest_update="2024-10-08",
    )

    raw_sarif = generate_report(project, dependencies=[dep_abandoned, dep_stale])
    data = json.loads(raw_sarif)
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    # Verify rules generated
    rule_ids = [r["id"] for r in rules]
    assert "PROM-STALE-ABANDONED" in rule_ids
    assert "PROM-STALE-LOW-ACTIVITY" in rule_ids

    rule_abandoned = next(r for r in rules if r["id"] == "PROM-STALE-ABANDONED")
    assert rule_abandoned["defaultConfiguration"]["level"] == "warning"
    assert rule_abandoned["properties"]["security-severity"] == "5.0"

    rule_stale = next(r for r in rules if r["id"] == "PROM-STALE-LOW-ACTIVITY")
    assert rule_stale["defaultConfiguration"]["level"] == "note"
    assert rule_stale["properties"]["security-severity"] == "3.0"

    # Verify results
    assert len(results) == 2
    res_abandoned = next(r for r in results if r["ruleId"] == "PROM-STALE-ABANDONED")
    assert res_abandoned["level"] == "warning"
    assert res_abandoned["message"]["text"].startswith("Abandoned dependency 'atob' (2.1.2):")
    assert "Unupdated for 4 years 1 month" in res_abandoned["message"]["text"]
    assert "Exceeds 3 years threshold." in res_abandoned["message"]["text"]
    assert res_abandoned["properties"]["dependency"]["threshold"] == "3 years"

    res_stale = next(r for r in results if r["ruleId"] == "PROM-STALE-LOW-ACTIVITY")
    assert res_stale["level"] == "note"
    assert res_stale["message"]["text"].startswith("Stale dependency 'cookie-parser' (1.4.4):")
    assert "Unupdated for 2 years 2 months" in res_stale["message"]["text"]
    assert "Exceeds 2 years threshold." in res_stale["message"]["text"]
    assert res_stale["properties"]["dependency"]["threshold"] == "2 years"


def test_generate_sarif_with_outdated_dependencies():
    project = Project(
        name="outdated-project",
        ecosystem="PyPI",
        version="1.0.0",
        path="/outdated",
        manifest_path="/outdated/pyproject.toml",
    )

    dep_severe_lag = Dependency(
        name="urllib3",
        version_spec="1.26.5",
        resolved_version="1.26.5",
        is_outdated=True,
        lag_days=500,  # > 1 year -> warning
        latest_version="2.2.0",
    )

    dep_moderate_lag = Dependency(
        name="certifi",
        version_spec="2023.7.22",
        resolved_version="2023.7.22",
        is_outdated=True,
        lag_days=90,  # <= 1 year -> note
        latest_version="2024.2.2",
    )

    raw_sarif = generate_report(project, dependencies=[dep_severe_lag, dep_moderate_lag])
    data = json.loads(raw_sarif)
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    # Verify rule is deduplicated
    outdated_rules = [r for r in rules if r["id"] == "PROM-OUTDATED-DEPENDENCY"]
    assert len(outdated_rules) == 1
    rule = outdated_rules[0]
    assert rule["name"] == "OutdatedDependency"
    assert "outdated" in rule["properties"]["tags"]

    # Verify results
    assert len(results) == 2
    res_severe = next(r for r in results if "urllib3" in r["message"]["text"])
    assert res_severe["level"] == "warning"
    assert res_severe["message"]["text"].startswith("Outdated dependency 'urllib3' (1.26.5):")
    assert "Upgrade to 2.2.0." in res_severe["message"]["text"]

    res_moderate = next(r for r in results if "certifi" in r["message"]["text"])
    assert res_moderate["level"] == "note"
    assert res_moderate["message"]["text"].startswith("Outdated dependency 'certifi' (2023.7.22):")
    assert "Upgrade to 2024.2.2." in res_moderate["message"]["text"]


def test_generate_sarif_with_deprecated_dependencies():
    project = Project(
        name="deprecated-project",
        ecosystem="npm",
        version="1.0.0",
        path="/deprecated",
        manifest_path="/deprecated/package.json",
    )

    dep_depr1 = Dependency(
        name="request",
        version_spec="2.88.0",
        resolved_version="2.88.0",
        is_deprecated=True,
    )

    dep_depr2 = Dependency(
        name="aws-sdk",
        version_spec="2.988.0",
        resolved_version="2.988.0",
        is_deprecated=True,
    )

    raw_sarif = generate_report(project, dependencies=[dep_depr1, dep_depr2])
    data = json.loads(raw_sarif)
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    # Verify rule deduplication
    depr_rules = [r for r in rules if r["id"] == "PROM-DEPRECATED-DEPENDENCY"]
    assert len(depr_rules) == 1
    rule = depr_rules[0]
    assert rule["name"] == "DeprecatedDependency"
    assert rule["defaultConfiguration"]["level"] == "warning"
    assert rule["properties"]["security-severity"] == "6.0"
    assert "deprecation" in rule["properties"]["tags"]

    # Verify results
    assert len(results) == 2
    for res in results:
        assert res["ruleId"] == "PROM-DEPRECATED-DEPENDENCY"
        assert res["level"] == "warning"
        assert res["message"]["text"].startswith("Deprecated dependency '")
        assert "Migrate to an active alternative." in res["message"]["text"]
        assert res["properties"]["dependency"]["isDeprecated"] is True


def test_generate_sarif_with_wildcard_dependencies():
    project = Project(
        name="wildcard-project",
        ecosystem="PyPI",
        version="1.0.0",
        path="/wildcard",
        manifest_path="/wildcard/pyproject.toml",
    )

    dep_star = Dependency(
        name="click",
        version_spec="*",
        resolved_version="8.5.1",
    )

    dep_latest = Dependency(
        name="requests",
        version_spec="latest",
        latest_version="2.31.0",
    )

    raw_sarif = generate_report(project, dependencies=[dep_star, dep_latest])
    data = json.loads(raw_sarif)
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    # Verify rule
    wc_rules = [r for r in rules if r["id"] == "PROM-WILDCARD-SPECIFIER"]
    assert len(wc_rules) == 1
    rule = wc_rules[0]
    assert rule["name"] == "WildcardDependencySpecifier"
    assert rule["defaultConfiguration"]["level"] == "note"
    assert rule["properties"]["security-severity"] == "2.0"
    assert "unpinned" in rule["properties"]["tags"]

    # Verify results
    assert len(results) == 2
    res_star = next(r for r in results if "click" in r["message"]["text"])
    assert res_star["level"] == "note"
    assert res_star["message"]["text"].startswith("Wildcard dependency 'click' (*):")
    assert "Pin to '^8.5.1'." in res_star["message"]["text"]
    assert res_star["properties"]["dependency"]["recommendedSpec"] == "^8.5.1"

    res_latest = next(r for r in results if "requests" in r["message"]["text"])
    assert res_latest["level"] == "note"
    assert res_latest["message"]["text"].startswith("Wildcard dependency 'requests' (latest):")
    assert "Pin to '^2.31.0'." in res_latest["message"]["text"]




