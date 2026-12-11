"""Version comparison engine tests TC_CVE_019..023 and R8 comparison codes."""

from __future__ import annotations

from CVE_Tool.models import (
    CMP_CONSTRAINT_DISJOINT,
    CMP_CONSTRAINT_OVERLAPS,
    CMP_EXACT_IN_RANGE,
    CMP_EXACT_OUTSIDE_RANGE,
    CMP_FIXED_GUARANTEED,
    CMP_UNPARSABLE,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    OUTCOME_LIKELY_AFFECTED,
    OUTCOME_POTENTIALLY_AFFECTED,
    OUTCOME_UNABLE_TO_DETERMINE,
    VersionRange,
)
from CVE_Tool.pipeline import assess
from CVE_Tool.version_engine import check_constraint_overlap, is_version_affected
from tests.conftest import FakeAdvisoryService, FakeGitHubService, advisory_from_ghsa_fixture


def test_tc_cve_019_unsupported_syntax() -> None:
    """TC_CVE_019: Constraints 'latest', 'workspace:*', and 'file:../lib' are handled safely with Low confidence."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2021_23337.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    )
    for bad_spec, expected_outcome in [
        ("latest", OUTCOME_POTENTIALLY_AFFECTED),
        ("workspace:*", OUTCOME_UNABLE_TO_DETERMINE),
        ("file:../lib", OUTCOME_UNABLE_TO_DETERMINE),
    ]:
        assert check_constraint_overlap(bad_spec, adv.affected_ranges, "npm").comparison_code == CMP_UNPARSABLE
        res = assess(
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
            "https://github.com/acme/node-bad",
            advisory_service=FakeAdvisoryService(adv),
            github_service=FakeGitHubService(
                {"package.json": f'{{"name":"node-bad","dependencies":{{"lodash":"{bad_spec}"}}}}'}
            ),
        )
        assert res.summary.outcome == expected_outcome
        assert res.summary.confidence == CONFIDENCE_LOW


def test_tc_cve_020_prerelease() -> None:
    """TC_CVE_020: PEP 440 pre-release 2.20.0rc1 sorts before 2.20.0 (inside < 2.20.0)."""
    ranges = [VersionRange(ecosystem="PyPI", raw_range="< 2.20.0", constraints=[("<", "2.20.0")])]
    check = is_version_affected("2.20.0rc1", ranges, "PyPI")
    assert check.is_affected is True
    assert check.comparison_code == CMP_EXACT_IN_RANGE


def test_tc_cve_021_numeric_ordering() -> None:
    """TC_CVE_021: Numeric (not string) ordering for < 2.10.0: 2.9.0 in, 2.10.0 out."""
    ranges = [VersionRange(ecosystem="PyPI", raw_range="< 2.10.0", constraints=[("<", "2.10.0")])]
    assert is_version_affected("2.9.0", ranges, "PyPI").is_affected is True
    assert is_version_affected("2.10.0", ranges, "PyPI").is_affected is False


def test_tc_cve_022_npm_caret_zero() -> None:
    """TC_CVE_022: npm ^0.2.3 expands to >=0.2.3 <0.3.0 and overlaps >=0.2.0 <0.2.5."""
    ranges = [VersionRange(ecosystem="npm", raw_range=">= 0.2.0, < 0.2.5", constraints=[(">=", "0.2.0"), ("<", "0.2.5")])]
    check = check_constraint_overlap("^0.2.3", ranges, "npm")
    assert check.status == "overlaps"
    assert check.comparison_code == CMP_CONSTRAINT_OVERLAPS
    assert ">= 0.2.3" in check.expanded_constraint and "< 0.3.0" in check.expanded_constraint


def test_tc_cve_023_multiple_ranges() -> None:
    """TC_CVE_023: Multiple affected ranges (>=1.0.0 <1.4.2 and >=2.0.0 <2.1.1); 2.0.5 is Likely affected (High)."""
    adv = advisory_from_ghsa_fixture(
        "advisories/ghsa_cve_2020_7598.json",
        "https://nvd.nist.gov/vuln/detail/CVE-2020-7598",
    )
    adv.affected_ranges = [
        VersionRange(ecosystem="npm", raw_range=">= 1.0.0, < 1.4.2", constraints=[(">=", "1.0.0"), ("<", "1.4.2")]),
        VersionRange(ecosystem="npm", raw_range=">= 2.0.0, < 2.1.1", constraints=[(">=", "2.0.0"), ("<", "2.1.1")]),
    ]
    adv.fixed_versions = ["1.4.2", "2.1.1"]

    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2020-7598",
        "https://github.com/acme/multi-range",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "package.json": '{"name":"multi","dependencies":{"minimist":"^2.0.0"}}',
                "package-lock.json": '{"name":"multi","lockfileVersion":3,"packages":{"node_modules/minimist":{"version":"2.0.5"}}}',
            }
        ),
    )
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_HIGH


def test_r8_all_six_comparison_codes() -> None:
    """R8: Verify all 6 comparison codes are produced accurately."""
    multi_ranges = [
        VersionRange(ecosystem="npm", raw_range="< 0.2.1", constraints=[("<", "0.2.1")]),
        VersionRange(ecosystem="npm", raw_range=">= 1.0.0, < 1.2.3", constraints=[(">=", "1.0.0"), ("<", "1.2.3")]),
    ]
    fixed = ["0.2.1", "1.2.3"]

    assert is_version_affected("0.2.0", multi_ranges, "npm", fixed).comparison_code == CMP_EXACT_IN_RANGE
    assert is_version_affected("0.2.3", multi_ranges, "npm", fixed).comparison_code == CMP_EXACT_OUTSIDE_RANGE
    assert is_version_affected("1.2.3", multi_ranges, "npm", fixed).comparison_code == CMP_FIXED_GUARANTEED
    assert is_version_affected("not-a-ver", multi_ranges, "npm", fixed).comparison_code == CMP_UNPARSABLE

    assert check_constraint_overlap("^1.1.0", multi_ranges, "npm", fixed).comparison_code == CMP_CONSTRAINT_OVERLAPS
    assert check_constraint_overlap(">=0.3.0 <0.9.0", multi_ranges, "npm", fixed).comparison_code == CMP_CONSTRAINT_DISJOINT
    assert check_constraint_overlap("^1.2.3", multi_ranges, "npm", fixed).comparison_code == CMP_FIXED_GUARANTEED
