"""Assessment tests TC_CVE_001..006, 011, 012, 013, 024, 026, 027 (CLI + GUI compatible)."""

from __future__ import annotations

from pathlib import Path

import pytest

from CVE_Tool.models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    OUTCOME_LIKELY_AFFECTED,
    OUTCOME_LIKELY_NOT_AFFECTED,
    OUTCOME_POTENTIALLY_AFFECTED,
    OUTCOME_UNABLE_TO_DETERMINE,
)
from CVE_Tool.pipeline import assess
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    advisory_from_ghsa_fixture,
    load_text_fixture,
    verify_cli_and_gui_output,
)


def test_tc_cve_001_exact_vulnerable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_001: Exact vulnerable version present in poetry.lock (Likely affected / High)."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    pyproject = load_text_fixture("manifest/pyproject_poetry.toml")
    poetry_lock = load_text_fixture("manifest/poetry_requests_2191.lock")

    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {"pyproject.toml": pyproject, "poetry.lock": poetry_lock, "src/app.py": "import requests\n"}
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    mod = res.evidence["modules"][0]
    assert mod.declared_constraint == "^2.19"
    assert mod.resolved_version == "2.19.1"
    assert mod.version_source_file == "poetry.lock"
    assert any("poetry.lock" in s.statement for s in res.reasoning_trail)
    assert any("2.20.0" in s.statement for s in res.reasoning_trail)

    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_002_exact_fixed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_002: Exact fixed version 2.20.0 present -> Likely not affected / High."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.20.0\n"}),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_NOT_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    assert "2.20.0" in res.summary.principal_reason
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_003_package_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_003: Affected package absent from direct dependencies -> Likely not affected / High."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "flask==3.0.0\n"}),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_NOT_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    assert any("transitive" in lim.lower() for lim in res.limitations)
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_004_constraint_overlap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_004: Manifest constraint >=2.18.0 overlaps < 2.20.0 -> Potentially affected / Medium."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests>=2.18.0\n"}),
    )
    assert res.summary.outcome == OUTCOME_POTENTIALLY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert "overlap" in res.summary.principal_reason.lower()
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_005_unpinned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_005: Package present, unpinned, no lockfile -> Potentially affected / Low."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests\n"}),
    )
    assert res.summary.outcome == OUTCOME_POTENTIALLY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_LOW
    assert "no version information" in res.summary.principal_reason.lower()
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_006_unparseable_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_006: Package present with git URL requirement -> Unable to determine / Low."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests @ git+https://github.com/psf/requests\n"}),
    )
    assert res.summary.outcome == OUTCOME_UNABLE_TO_DETERMINE
    assert res.summary.confidence == CONFIDENCE_LOW
    assert "requests" in res.summary.principal_reason.lower()
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_011_unsupported_ecosystem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_011: Advisory concerns unsupported ecosystem (Maven) -> Unable to determine / Low."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2021_44228.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    )
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.31.0\n"}),
    )
    assert res.summary.outcome == OUTCOME_UNABLE_TO_DETERMINE
    assert res.summary.confidence == CONFIDENCE_LOW
    assert "Maven" in res.summary.principal_reason
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_012_condition(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_012: Advisory contains platform/config condition; outcome preserved, confidence lowered."""
    adv = advisory_from_ghsa_fixture("advisories/synthetic_condition_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert len(res.evidence["configuration"]) == 1
    assert res.evidence["configuration"][0].status == "unverified"
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_013_conflict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_013: Conflicting requirements.txt (2.19.1) vs poetry.lock (2.31.0) uses lockfile, lowers confidence."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    poetry_lock = load_text_fixture("manifest/poetry_requests_2191.lock").replace("2.19.1", "2.31.0")

    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/conflict-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "requirements.txt": "requests==2.19.1\n",
                "poetry.lock": poetry_lock,
            }
        ),
    )
    # Lockfile 2.31.0 is outside < 2.20.0 -> Likely not affected, Medium (lowered from High due to conflict)
    assert res.summary.outcome == OUTCOME_LIKELY_NOT_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert len(res.evidence["conflicts"]) == 1
    conflict = res.evidence["conflicts"][0]
    assert conflict.file_a == "poetry.lock"
    assert conflict.file_b == "requirements.txt"
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/conflict-app", tmp_path, monkeypatch
    )


def test_tc_cve_024_constraint_excludes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_024: Constraint requests>=2.25.0 vs < 2.20.0 -> Likely not affected / Medium."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests>=2.25.0\n"}),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_NOT_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert any("excludes every vulnerable version" in a.lower() or "lockfile" in a.lower() for a in res.assumptions)
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_026_npm_exact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_026: npm/lodash < 4.17.21 with package-lock.json 4.17.15 -> Likely affected / High."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2021_23337.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    )
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        "https://github.com/acme/node-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "package.json": '{"name":"node-app","dependencies":{"lodash":"^4.17.0"}}',
                "package-lock.json": '{"name":"node-app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}',
            }
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    assert res.evidence["modules"][0].resolved_version == "4.17.15"
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2021-23337", "https://github.com/acme/node-app", tmp_path, monkeypatch
    )


def test_tc_cve_027_monorepo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_027: Monorepo with /api (2.19.1) and /worker (2.31.0) reports each module & aggregates."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/mono-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "api/requirements.txt": "requests==2.19.1\n",
                "worker/requirements.txt": "requests==2.31.0\n",
            }
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH
    by_mod = {m.module_path: m for m in res.evidence["modules"]}
    assert by_mod["api"].outcome == OUTCOME_LIKELY_AFFECTED
    assert by_mod["worker"].outcome == OUTCOME_LIKELY_NOT_AFFECTED
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/mono-app", tmp_path, monkeypatch
    )


def test_r10_four_dimensions_and_truncated_tree() -> None:
    """R10/R4: Four separate dimensions exist and truncated tree lowers confidence to Low."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/trunc-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}, truncated=True),
    )
    assert set(res.dimensions.keys()) == {"package_version", "code_use", "configuration", "overall"}
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_LOW
    assert any("truncated" in w.lower() for w in res.warnings)


def test_r11_missing_ranges_unable_to_determine() -> None:
    """R11: Advisory without affected version ranges yields Unable to determine / Low."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    adv.affected_ranges = []
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/no-range",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}),
    )
    assert res.summary.outcome == OUTCOME_UNABLE_TO_DETERMINE
    assert res.summary.confidence == CONFIDENCE_LOW
