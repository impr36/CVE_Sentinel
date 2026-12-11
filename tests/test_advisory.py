"""Advisory retrieval, parsing, and CPE mapping tests (TC_CVE_008, 014, 015, R2, R3)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from CVE_Tool.advisory_service import AdvisoryService
from CVE_Tool.decision_engine import build_assessment_result
from CVE_Tool.dependency_analyzer import RepositoryDependencies
from CVE_Tool.models import CONFIDENCE_LOW, OUTCOME_UNABLE_TO_DETERMINE
from CVE_Tool.pipeline import assess
from CVE_Tool.validators import parse_advisory_url, parse_repo_url
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    load_json_fixture,
    verify_cli_and_gui_output,
)


def _mock_response(status_code: int, json_data=None, headers=None, json_raises: bool = False):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.content = b"{}"
    if json_raises:
        resp.json.side_effect = ValueError("Malformed JSON")
    else:
        resp.json.return_value = json_data
    return resp


def test_tc_cve_008_not_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_008: Well-formed CVE URL that does not exist (404) yields Unable to determine / Low."""
    svc = AdvisoryService()
    with patch("CVE_Tool.advisory_service.requests.get", return_value=_mock_response(404)):
        adv = svc.fetch_advisory(parse_advisory_url("https://nvd.nist.gov/vuln/detail/CVE-2099-99999"))

    assert adv.raw_error is not None
    assert "not found" in adv.raw_error.lower()

    res = build_assessment_result(
        parse_advisory_url("https://nvd.nist.gov/vuln/detail/CVE-2099-99999"),
        parse_repo_url("https://github.com/acme/repo"),
        adv,
        {"default_branch": "main", "commit_sha": "abc1234"},
        RepositoryDependencies(),
        [],
    )
    assert res.summary.outcome == OUTCOME_UNABLE_TO_DETERMINE
    assert res.summary.confidence == CONFIDENCE_LOW
    assert len(res.errors) == 1
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2099-99999", "https://github.com/acme/repo", tmp_path, monkeypatch
    )


def test_tc_cve_014_no_package_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_014: Advisory retrieved with empty vulnerabilities/affected list -> Unable to determine / Low."""
    empty_ghsa = {
        "ghsa_id": "GHSA-0000-0000-0000",
        "cve_id": "CVE-2024-99999",
        "summary": "Advisory missing package metadata",
        "description": "No structured package entries available.",
        "vulnerabilities": [],
    }
    svc = AdvisoryService()
    with patch("CVE_Tool.advisory_service.requests.get", return_value=_mock_response(200, empty_ghsa)):
        adv = svc.fetch_advisory(parse_advisory_url("https://github.com/advisories/GHSA-0000-0000-0000"))

    assert adv.package_name is None
    res = assess(
        "https://github.com/advisories/GHSA-0000-0000-0000",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}),
    )
    assert res.summary.outcome == OUTCOME_UNABLE_TO_DETERMINE
    assert res.summary.confidence == CONFIDENCE_LOW
    assert "affected package" in res.summary.principal_reason.lower()
    verify_cli_and_gui_output(
        res, "https://github.com/advisories/GHSA-0000-0000-0000", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_tc_cve_015_cpe_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_015: Only NVD CPE data (python-requests:requests) maps heuristically; confidence Low."""
    nvd_payload = load_json_fixture("advisories/synthetic_nvd_cpe_only.json")
    nvd_payload["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = (
        "cpe:2.3:a:python-requests:requests:*:*:*:*:*:*:*:*"
    )
    svc = AdvisoryService()
    with patch(
        "CVE_Tool.advisory_service.requests.get",
        side_effect=[_mock_response(200, []), _mock_response(200, nvd_payload), _mock_response(404)],
    ):
        adv = svc.fetch_advisory(parse_advisory_url("https://nvd.nist.gov/vuln/detail/CVE-2018-18074"))

    assert adv.ecosystem == "PyPI"
    assert adv.package_name == "requests"
    assert adv.mapping_method == "heuristic_cpe"

    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService({"requirements.txt": "requests==2.19.1\n"}),
    )
    assert res.summary.confidence == CONFIDENCE_LOW
    assert any("heuristic" in a.lower() for a in res.assumptions)
    verify_cli_and_gui_output(
        res, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )


def test_r2_nvd_osv_cross_reference_and_provenance() -> None:
    """R2: NVD CVE metadata cross-referenced with OSV.dev supplies structured ranges, symbols & provenance."""
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-32681",
                    "published": "2023-05-22T20:15:00.000",
                    "descriptions": [{"lang": "en", "value": "Requests leaks Proxy-Authorization headers on redirect."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"version": "3.1", "baseScore": 6.1, "baseSeverity": "MEDIUM", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-200"}]}],
                    "references": [{"url": "https://github.com/psf/requests/commit/74ea7cf", "tags": ["Patch"]}],
                }
            }
        ]
    }
    osv_payload = {
        "id": "GHSA-j8r2-6x86-q33q",
        "aliases": ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                "ecosystem_specific": {"imports": [{"path": "requests.sessions", "symbols": ["rebuild_proxies"]}]},
            }
        ],
    }

    svc = AdvisoryService()
    with patch(
        "CVE_Tool.advisory_service.requests.get",
        side_effect=[_mock_response(200, []), _mock_response(200, nvd_payload), _mock_response(200, osv_payload)],
    ):
        adv = svc.fetch_advisory(parse_advisory_url("https://nvd.nist.gov/vuln/detail/CVE-2023-32681"))

    assert adv.ecosystem == "PyPI"
    assert adv.package_name == "requests"
    assert adv.mapping_method == "authoritative"
    assert adv.fixed_versions == ["2.31.0"]
    assert "rebuild_proxies" in adv.affected_symbols
    assert adv.provenance["cve_id"] == "NVD API 2.0"
    assert adv.provenance["affected_ranges"] == "OSV.dev"


def test_r3_conditions_verifiable_and_tagged_references() -> None:
    """R3: Extracts verifiable conditions and tagged references."""
    ghsa_payload = load_json_fixture("advisories/synthetic_condition_cve_2018_18074.json")
    svc = AdvisoryService()
    with patch("CVE_Tool.advisory_service.requests.get", return_value=_mock_response(200, ghsa_payload[0])):
        adv = svc.fetch_advisory(parse_advisory_url("https://github.com/advisories/GHSA-x84v-xcm2-53pg"))

    assert len(adv.conditions) >= 1
    assert adv.conditions[0].verifiable is True
    assert len(adv.tagged_references) >= 1
