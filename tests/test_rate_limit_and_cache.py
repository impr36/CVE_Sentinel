"""Tests for GitHub rate-limit handling, ETag 304 caching, raw fetches, and partial degradation."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest

from CVE_Tool.cache import ResponseCache
from CVE_Tool.github_service import GitHubService, default_max_api_calls
from CVE_Tool.models import CONFIDENCE_MEDIUM, OUTCOME_LIKELY_AFFECTED, RateLimited
from CVE_Tool.pipeline import assess
from CVE_Tool.reporting import render_canonical_html, render_canonical_json
from CVE_Tool.validators import parse_advisory_url
from tests.conftest import FakeAdvisoryService, advisory_from_ghsa_fixture
from Web import config as web_config
from Web.app import create_app
from Web.services import assessment_service, rate_limit_state


def _mock_http(
    status_code: int,
    headers: dict | None = None,
    json_data=None,
    content: bytes = b"",
):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_data if json_data is not None else {}
    resp.content = content
    return resp


def test_lowercase_cve_and_trailing_slashes_normalized() -> None:
    """Requirement 5: Accept lowercase CVE/GHSA IDs and trailing slashes."""
    nvd = parse_advisory_url("https://nvd.nist.gov/vuln/detail/cve-2018-18074/")
    assert nvd.advisory_id == "CVE-2018-18074"
    ghsa = parse_advisory_url("https://github.com/advisories/ghsa-x84v-xcm2-53pg/")
    assert ghsa.advisory_id == "GHSA-x84v-xcm2-53pg"


def test_403_rate_limit_zero_remaining_and_429_retry_after() -> None:
    """Requirement 6: 403 with X-RateLimit-Remaining: 0 and 429 with Retry-After."""
    svc = GitHubService()

    headers_403 = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1797000000"}
    with patch("CVE_Tool.github_service.requests.get", return_value=_mock_http(403, headers=headers_403)):
        with pytest.raises(RateLimited) as exc_403:
            svc.get_repo_metadata("psf", "requests")
    assert exc_403.value.reset_at is not None
    assert exc_403.value.reset_local is not None
    assert exc_403.value.reset_epoch == 1797000000

    svc2 = GitHubService()
    headers_429 = {"Retry-After": "120"}
    with patch("CVE_Tool.github_service.requests.get", return_value=_mock_http(429, headers=headers_429)):
        with pytest.raises(RateLimited) as exc_429:
            svc2.get_repo_metadata("psf", "requests")
    assert exc_429.value.retry_after == 120
    assert exc_429.value.reset_epoch is not None


def test_304_conditional_etag_cache_hit_on_disk(tmp_path: Path) -> None:
    """Requirement 1 & 6: Disk cache + ETag If-None-Match 304 hit does not count against limit."""
    cache = ResponseCache(cache_dir=tmp_path, ttl_seconds=3600, persist_to_disk=True)
    svc1 = GitHubService(cache=cache)

    with patch(
        "CVE_Tool.github_service.requests.get",
        side_effect=[
            _mock_http(
                200,
                headers={"ETag": '"etag-repo-1"', "X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "59"},
                json_data={"default_branch": "main", "private": False},
            ),
            _mock_http(
                200,
                headers={"ETag": '"etag-commit-1"', "X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "58"},
                json_data={"sha": "abc1234"},
            ),
        ],
    ):
        meta = svc1.get_repo_metadata("psf", "requests")
        assert meta.commit_sha == "abc1234"
        assert svc1.requests_made == 2

    # Force cached entries to expire TTL so conditional If-None-Match is sent
    for entry in cache._memory.values():
        entry.stored_at -= 7200
    for disk_file in tmp_path.glob("*.json"):
        raw = json.loads(disk_file.read_text(encoding="utf-8"))
        raw["stored_at"] -= 7200
        disk_file.write_text(json.dumps(raw), encoding="utf-8")

    # Fresh service reads from disk cache and gets 304 Not Modified (does NOT count toward requests_made)
    cache2 = ResponseCache(cache_dir=tmp_path, ttl_seconds=3600, persist_to_disk=True)
    svc2 = GitHubService(cache=cache2)
    with patch(
        "CVE_Tool.github_service.requests.get",
        side_effect=[
            _mock_http(304, headers={"ETag": '"etag-repo-1"', "X-RateLimit-Remaining": "58"}),
            _mock_http(304, headers={"ETag": '"etag-commit-1"', "X-RateLimit-Remaining": "58"}),
        ],
    ) as mock_get:
        meta2 = svc2.get_repo_metadata("psf", "requests")
        assert meta2.commit_sha == "abc1234"
        assert svc2.etag_304_hits == 2
        assert svc2.requests_made == 0
        sent_headers = mock_get.call_args_list[0].kwargs["headers"]
        assert sent_headers["If-None-Match"] == '"etag-repo-1"'


def test_raw_githubusercontent_fetch_does_not_use_rest_budget(tmp_path: Path) -> None:
    """Requirement 1 & 6: File contents come from raw.githubusercontent.com and don't consume MAX_API_CALLS."""
    cache = ResponseCache(cache_dir=tmp_path, ttl_seconds=3600, persist_to_disk=False)
    svc = GitHubService(max_api_calls=3, cache=cache)

    with patch(
        "CVE_Tool.github_service.requests.get",
        side_effect=[
            _mock_http(200, headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "59"}, json_data={"default_branch": "main", "private": False}),
            _mock_http(200, headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "58"}, json_data={"sha": "sha1"}),
            _mock_http(200, headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "57"}, json_data={"tree": [{"type": "blob", "path": "requirements.txt"}], "truncated": False}),
            _mock_http(200, content=b"requests==2.19.1\n"),
        ],
    ) as mock_get:
        svc.get_repo_metadata("acme", "demo")
        svc.get_repo_tree("acme", "demo", "sha1")
        text = svc.fetch_file_content("acme", "demo", "sha1", "requirements.txt")
        assert "requests==2.19.1" in text
        assert mock_get.call_args_list[3].args[0].startswith("https://raw.githubusercontent.com/acme/demo/sha1/requirements.txt")

    usage = svc.get_api_usage()
    assert usage["rest_api_calls"] == 3
    assert usage["raw_files_fetched"] == 1
    assert usage["rate_limit_remaining"] == 57


def test_default_max_api_calls_scales_with_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """Requirement 1: MAX_API_CALLS defaults to 25 without token and 150 with token."""
    monkeypatch.delenv("CVE_SENTINEL_MAX_API_CALLS", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert default_max_api_calls() == 25

    monkeypatch.setenv("GITHUB_TOKEN", "ghp_dummy_token_for_unit_test")
    assert default_max_api_calls() == 150


def test_budget_exhaustion_ordering_and_partial_result_degradation() -> None:
    """Requirement 1, 2 & 6: Priority manifests -> config -> source; rate limit after manifests yields partial result."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    fetch_order: list[str] = []

    class PriorityMockGitHub(GitHubService):
        def get_repo_metadata(self, owner, repo, branch=None):
            from CVE_Tool.github_service import RepoMetadata
            self.requests_made = 2
            self.rate_limit_limit = 60
            self.rate_limit_remaining = 5
            return RepoMetadata(owner=owner, repo=repo, default_branch="main", commit_sha="sha123", html_url=f"https://github.com/{owner}/{repo}")

        def get_repo_tree(self, owner, repo, commit_sha):
            from CVE_Tool.github_service import RepoTree
            self.requests_made = 3
            return RepoTree(paths=["requirements.txt", "Dockerfile", "src/app.py"], truncated=False)

        def fetch_file_content(self, owner, repo, commit_sha, file_path):
            fetch_order.append(file_path)
            if file_path == "requirements.txt":
                return "requests==2.19.1\n"
            if file_path == "Dockerfile":
                return "FROM python:3.11-slim\n"
            # Rate limit hits when trying to inspect source file
            raise RateLimited(
                "Rate limited on source fetch",
                service="GitHub",
                reset_at="2026-12-12 01:00:00 UTC",
                reset_local="2026-12-12 06:30:00 IST",
                reset_epoch=1797037200,
            )

    gh = PriorityMockGitHub()
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/partial-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=gh,
    )

    # Order: manifests -> config -> source
    assert fetch_order == ["requirements.txt", "Dockerfile", "src/app.py"]

    # Partial degradation: package_version kept, code_use marked not inspected (rate limit), confidence lowered
    assert res.summary.outcome == OUTCOME_LIKELY_AFFECTED
    assert res.summary.confidence == CONFIDENCE_MEDIUM
    assert res.dimensions["package_version"].status == "Applicable"
    assert res.dimensions["code_use"].status == "not inspected (rate limit)"
    assert any("partial result" in w.lower() for w in res.warnings)

    # Both canonical JSON and HTML reports contain the warning and dimension status
    can_json = json.loads(render_canonical_json(res))
    assert can_json["dimensions"]["code_use"]["status"] == "not inspected (rate limit)"
    assert any("partial result" in w.lower() for w in can_json["warnings"])

    can_html = render_canonical_html(res)
    assert "not inspected (rate limit)" in can_html
    assert "Partial result" in can_html


def test_startup_rate_limit_probe_and_web_low_quota_and_countdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirements 2, 3, 4: /rate_limit startup probe, low-quota warning (<10), and 429 countdown."""
    monkeypatch.setattr(web_config, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(assessment_service, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(rate_limit_state, "_STATE", rate_limit_state.RateLimitState())
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_never_rendered")

    with patch(
        "Web.services.rate_limit_state.requests.get",
        return_value=_mock_http(
            200,
            json_data={"resources": {"core": {"limit": 5000, "remaining": 7, "reset": 1797037200}}},
        ),
    ):
        state = rate_limit_state.probe_github_rate_limit()
    assert state.limit == 5000
    assert state.remaining == 7
    assert state.low_quota is True

    app = create_app()
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "5000 requests/hour" in home.text
    assert "7 remaining" in home.text
    assert "Low GitHub API quota warning" in home.text
    assert "ghp_test_never_rendered" not in home.text

    # Trigger 429 error page and verify UTC, local, countdown, and script
    marker = 'name="csrf_token" value="'
    start = home.text.index(marker) + len(marker)
    csrf = home.text[start : home.text.index('"', start)]

    with patch(
        "Web.services.assessment_service.assess",
        side_effect=RateLimited(
            "rate limit hit",
            service="GitHub",
            reset_at="2026-12-12 01:00:00 UTC",
            reset_local="2026-12-12 06:30:00 IST",
            reset_epoch=1797037200,
        ),
    ):
        err_resp = client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/py-app",
                "csrf_token": csrf,
            },
        )
    assert err_resp.status_code == 429
    assert "2026-12-12 01:00:00 UTC" in err_resp.text
    assert "2026-12-12 06:30:00 IST" in err_resp.text
    assert 'data-reset-epoch="1797037200"' in err_resp.text
    assert "/static/js/error.js" in err_resp.text
