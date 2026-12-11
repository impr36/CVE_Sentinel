"""GitHub API error, rate-limit, timeout, and budget tests (TC_CVE_010, 017, 018, R4)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
import requests

from CVE_Tool.__main__ import main as cli_main
from CVE_Tool.github_service import GitHubService
from CVE_Tool.models import RateLimited, RepoNotFound, ServiceUnavailable
from Web import config as web_config
from Web.app import create_app
from Web.services import assessment_service


def _mock_resp(status_code: int, headers=None, json_data=None, content: bytes = b"requests==2.19.1\n"):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_data or {}
    resp.content = content
    return resp


def _web_post_assess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, side_effect):
    monkeypatch.setattr(web_config, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(assessment_service, "REPORTS_DIR", tmp_path)
    client = TestClient(create_app())
    home = client.get("/")
    marker = 'name="csrf_token" value="'
    start = home.text.index(marker) + len(marker)
    csrf = home.text[start : home.text.index('"', start)]
    with patch("Web.services.assessment_service.assess", side_effect=side_effect):
        return client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/does-not-exist-xyz",
                "csrf_token": csrf,
            },
        )


def test_tc_cve_010_repo_404(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_010: Missing/private repo (404) produces clear error in service, CLI, and GUI."""
    svc = GitHubService()
    with patch("CVE_Tool.github_service.requests.get", return_value=_mock_resp(404)):
        with pytest.raises(RepoNotFound) as exc_info:
            svc.get_repo_metadata("owner", "does-not-exist-xyz")
    msg = str(exc_info.value).lower()
    assert "not found" in msg
    assert "private" in msg

    with patch("CVE_Tool.__main__.assess", side_effect=RepoNotFound(str(exc_info.value))):
        rc = cli_main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/owner/does-not-exist-xyz"])
    assert rc != 0

    web_resp = _web_post_assess(tmp_path, monkeypatch, RepoNotFound(str(exc_info.value)))
    assert web_resp.status_code == 404
    assert "Repository not found" in web_resp.text


def test_tc_cve_017_rate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_017: 403 with X-RateLimit-Remaining: 0 gives reset time & GITHUB_TOKEN hint in CLI and GUI."""
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_should_never_leak")
    svc = GitHubService()
    headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1797000000"}
    with patch("CVE_Tool.github_service.requests.get", return_value=_mock_resp(403, headers=headers)):
        with pytest.raises(RateLimited) as exc_info:
            svc.get_repo_metadata("psf", "requests")
    assert "GITHUB_TOKEN" in str(exc_info.value)
    assert exc_info.value.reset_at is not None
    assert "ghp_secret_should_never_leak" not in str(exc_info.value)

    with patch("CVE_Tool.__main__.assess", side_effect=exc_info.value):
        rc = cli_main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/psf/requests"])
    assert rc != 0

    web_resp = _web_post_assess(tmp_path, monkeypatch, exc_info.value)
    assert web_resp.status_code == 429
    assert "GITHUB_TOKEN" in web_resp.text
    assert "ghp_secret_should_never_leak" not in web_resp.text


def test_tc_cve_018_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_018: requests.Timeout and HTTP 500 produce clear service-failure errors in CLI and GUI."""
    svc = GitHubService()
    with patch("CVE_Tool.github_service.requests.get", side_effect=requests.Timeout("timed out")):
        with pytest.raises(ServiceUnavailable) as exc_to:
            svc.get_repo_metadata("psf", "requests")
    assert "timed out" in str(exc_to.value).lower()

    with patch("CVE_Tool.github_service.requests.get", return_value=_mock_resp(500)):
        with pytest.raises(ServiceUnavailable) as exc_500:
            svc.get_repo_metadata("psf", "requests")
    assert "500" in str(exc_500.value)

    with patch("CVE_Tool.__main__.assess", side_effect=exc_500.value):
        rc = cli_main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/psf/requests"])
    assert rc != 0

    web_resp = _web_post_assess(tmp_path, monkeypatch, exc_500.value)
    assert web_resp.status_code == 502


def test_r4_budget_caching_and_api_usage() -> None:
    """R4: Tracks REST calls separately from uncounted raw fetches and enforces budgets."""
    svc = GitHubService(max_files_fetched=1, max_file_bytes=50, max_total_bytes=100)
    headers = {"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "4999"}

    with patch(
        "CVE_Tool.github_service.requests.get",
        side_effect=[
            _mock_resp(200, headers=headers, json_data={"default_branch": "main", "private": False}),
            _mock_resp(200, headers=headers, json_data={"sha": "abc1234"}),
            _mock_resp(200, headers=headers, content=b"requests==2.19.1\n"),
        ],
    ) as mock_get:
        meta = svc.get_repo_metadata("psf", "requests")
        assert meta.commit_sha == "abc1234"
        content_1 = svc.fetch_file_content("psf", "requests", "abc1234", "requirements.txt")
        content_2 = svc.fetch_file_content("psf", "requests", "abc1234", "requirements.txt")
        assert content_1 == content_2
        assert mock_get.call_count == 3

        with pytest.raises(ServiceUnavailable):
            svc.fetch_file_content("psf", "requests", "abc1234", "pyproject.toml")

    usage = svc.get_api_usage()
    assert usage["requests_used"] == 2
    assert usage["raw_files_fetched"] == 1
    assert usage["budget_exceeded"] is True
    assert usage["rate_limit_remaining"] == 4999
