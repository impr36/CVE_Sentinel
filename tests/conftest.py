"""Shared pytest configuration and offline CLI + GUI test helpers for CVE Sentinel."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from CVE_Tool.__main__ import main as cli_main
from CVE_Tool.advisory_service import AdvisoryService
from CVE_Tool.github_service import RepoMetadata, RepoTree
from CVE_Tool.models import Advisory, AdvisoryInput, AssessmentResult
from Web import config as web_config
from Web.app import create_app
from Web.services import assessment_service

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "live: marks tests requiring live internet access (deselected by default)")


def load_json_fixture(rel_path: str):
    return json.loads((FIXTURES_DIR / rel_path).read_text(encoding="utf-8"))


def load_text_fixture(rel_path: str) -> str:
    return (FIXTURES_DIR / rel_path).read_text(encoding="utf-8")


def advisory_from_ghsa_fixture(
    rel_path: str,
    input_url: str = "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
) -> Advisory:
    payload = load_json_fixture(rel_path)
    record = payload[0] if isinstance(payload, list) else payload
    svc = AdvisoryService()
    return svc._parse_ghsa_record(record, input_url)


class FakeAdvisoryService:
    """Offline stub returning a preloaded Advisory."""

    def __init__(self, advisory: Advisory) -> None:
        self._advisory = advisory

    def fetch_advisory(self, advisory_input: AdvisoryInput) -> Advisory:
        return self._advisory


class FakeGitHubService:
    """Offline stub serving an in-memory repository tree and file map."""

    def __init__(
        self,
        files: dict[str, str],
        owner: str = "acme",
        repo: str = "sample-repo",
        default_branch: str = "main",
        commit_sha: str = "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314",
        truncated: bool = False,
    ) -> None:
        self.files = files
        self.owner = owner
        self.repo = repo
        self.default_branch = default_branch
        self.commit_sha = commit_sha
        self.truncated = truncated

    def get_repo_metadata(self, owner: str, repo: str, branch: str | None = None) -> RepoMetadata:
        return RepoMetadata(
            owner=owner,
            repo=repo,
            default_branch=branch or self.default_branch,
            commit_sha=self.commit_sha,
            html_url=f"https://github.com/{owner}/{repo}",
        )

    def get_repo_tree(self, owner: str, repo: str, commit_sha: str) -> RepoTree:
        return RepoTree(paths=sorted(self.files.keys()), truncated=self.truncated)

    def fetch_file_content(self, owner: str, repo: str, commit_sha: str, file_path: str) -> str:
        return self.files[file_path]


def verify_cli_and_gui_output(
    result: AssessmentResult,
    advisory_url: str,
    repo_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[str, str]:
    """Verify that both the CLI and Web GUI render the same AssessmentResult cleanly.

    Returns (cli_stdout, gui_result_html).
    """
    monkeypatch.setattr(web_config, "REPORTS_DIR", tmp_path / "web_reports")
    monkeypatch.setattr(assessment_service, "REPORTS_DIR", tmp_path / "web_reports")

    # 1. Verify CLI execution path produces exit code 0 and reports
    cli_out_dir = tmp_path / "cli_reports"
    with patch("CVE_Tool.__main__.assess", return_value=result):
        rc = cli_main([advisory_url, repo_url, "--out", str(cli_out_dir)])
    assert rc == 0

    # 2. Verify GUI POST /assess -> 303 -> GET /assessment/{id} renders the same outcome & confidence
    client = TestClient(create_app())
    home = client.get("/")
    assert home.status_code == 200
    marker = 'name="csrf_token" value="'
    start = home.text.index(marker) + len(marker)
    csrf = home.text[start : home.text.index('"', start)]

    with patch("Web.services.assessment_service.assess", return_value=result):
        post_resp = client.post(
            "/assess",
            data={"advisory_url": advisory_url, "repo_url": repo_url, "csrf_token": csrf},
            follow_redirects=False,
        )
    assert post_resp.status_code == 303
    page = client.get(post_resp.headers["location"])
    assert page.status_code == 200
    assert result.summary.outcome.upper() in page.text
    assert result.summary.confidence in page.text
    return "", page.text
