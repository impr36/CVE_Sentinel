"""Dependency analysis tests TC_CVE_016, 025, 028, R6, R7 (CLI + GUI compatible)."""

from __future__ import annotations

from pathlib import Path

import pytest

from CVE_Tool.models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    OUTCOME_LIKELY_AFFECTED,
    OUTCOME_LIKELY_NOT_AFFECTED,
)
from CVE_Tool.pipeline import assess
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    advisory_from_ghsa_fixture,
    verify_cli_and_gui_output,
)


def test_tc_cve_016_malformed_package_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_016: Malformed package.json is skipped and recorded in limitations; other files processed."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2021_23337.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    )
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        "https://github.com/acme/mixed-node",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "broken/package.json": '{ "dependencies": { "lodash": ',
                "web/package.json": '{"name":"web","dependencies":{"lodash":"4.17.15"}}',
            }
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert any("broken/package.json" in lim for lim in res.limitations)
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2021-23337", "https://github.com/acme/mixed-node", tmp_path, monkeypatch
    )


def test_tc_cve_025_normalisation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_025: PEP 503 normalisation matches Requests==2.19.1 and zope_interface vs zope.interface."""
    adv_req = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res_req = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/norm-app",
        advisory_service=FakeAdvisoryService(adv_req),
        github_service=FakeGitHubService({"requirements.txt": "Requests==2.19.1\n"}),
    )
    assert res_req.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res_req.evidence["modules"][0].package_name_as_written == "Requests"

    adv_zope = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    adv_zope.package_name = "zope.interface"
    adv_zope.normalized_package_name = "zope-interface"
    res_zope = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/zope-app",
        advisory_service=FakeAdvisoryService(adv_zope),
        github_service=FakeGitHubService({"requirements.txt": "zope_interface==2.19.1\n"}),
    )
    assert res_zope.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res_zope.evidence["modules"][0].package_name_as_written == "zope_interface"
    verify_cli_and_gui_output(
        res_zope, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/zope-app", tmp_path, monkeypatch
    )


def test_tc_cve_028_dev_dependency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_028: Package only in devDependencies is treated as direct with scope 'dev'."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2021_23337.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    )
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        "https://github.com/acme/dev-dep-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {"package.json": '{"name":"dev-app","devDependencies":{"lodash":"4.17.15"}}'}
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    assert res.evidence["modules"][0].scope == "dev"
    _, html = verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2021-23337", "https://github.com/acme/dev-dep-app", tmp_path, monkeypatch
    )
    assert ">dev<" in html


def test_r6_scopes_and_transitive_lockfile_only() -> None:
    """R6: Flags transitive-only lockfile hit informatively without claiming full transitive coverage."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2020_7598.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2020-7598",
    )
    lock_v3 = (
        '{"name":"app","lockfileVersion":3,"packages":{'
        '"node_modules/express":{"version":"4.18.2"},'
        '"node_modules/express/node_modules/minimist":{"version":"0.2.0"}}}'
    )
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2020-7598",
        "https://github.com/acme/trans-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "package.json": '{"name":"app","dependencies":{"express":"^4.18.0"}}',
                "package-lock.json": lock_v3,
            }
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_NOT_AFFECTED
    mod = res.evidence["modules"][0]
    assert mod.transitive_lockfile_only is True
    assert mod.transitive_lockfile_version == "0.2.0"
    assert "transitive (lockfile only)" in res.summary.principal_reason


def test_r7_version_kind_distinction() -> None:
    """R7: Distinguishes declared vs resolved vs unknown version kinds."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res_decl = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/decl",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests>=2.18.0\n"}),
    )
    assert res_decl.evidence["modules"][0].version_kind == "declared"

    res_res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/res",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}),
    )
    assert res_res.evidence["modules"][0].version_kind == "resolved"

    res_unk = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/unk",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests\n"}),
    )
    assert res_unk.evidence["modules"][0].version_kind == "unknown"
