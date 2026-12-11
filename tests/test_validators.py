"""Tests for URL validation in both CLI and Web GUI (TC_CVE_007, TC_CVE_009, R1)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from CVE_Tool.__main__ import main as cli_main
from CVE_Tool.models import InvalidAdvisoryUrl, InvalidRepoUrl
from CVE_Tool.validators import (
    build_github_blob_url,
    normalize_package_name,
    parse_advisory_url,
    parse_repo_url,
    sanitize_filename_part,
)
from Web import config as web_config
from Web.app import create_app
from Web.services import assessment_service


def _post_invalid_in_gui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    advisory_url: str,
    repo_url: str,
):
    monkeypatch.setattr(web_config, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(assessment_service, "REPORTS_DIR", tmp_path)
    client = TestClient(create_app())
    home = client.get("/")
    marker = 'name="csrf_token" value="'
    start = home.text.index(marker) + len(marker)
    csrf = home.text[start : home.text.index('"', start)]
    return client.post(
        "/assess",
        data={"advisory_url": advisory_url, "repo_url": repo_url, "csrf_token": csrf},
    )


def test_tc_cve_007_invalid_advisory_urls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """TC_CVE_007 / R1: Malformed or unsupported advisory URLs are rejected in validator, CLI, and GUI."""
    bad_urls = [
        "https://example.com/not-a-cve",
        "https://nvd.nist.gov/vuln/detail/CVE-18074",
        "http://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/advisories/GHSA-bad",
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074?foo=bar",
        "",
    ]
    for url in bad_urls:
        with pytest.raises(InvalidAdvisoryUrl) as exc_info:
            parse_advisory_url(url)
        msg = str(exc_info.value)
        assert "NVD" in msg or "GitHub Advisory" in msg

    # Verify CLI rejects with non-zero exit code, no traceback, and no report written
    out_dir = tmp_path / "cli_out"
    rc = cli_main(["https://example.com/not-a-cve", "https://github.com/psf/requests", "--out", str(out_dir)])
    assert rc != 0
    assert not out_dir.exists()
    assert "Traceback" not in capsys.readouterr().err

    # Verify GUI rejects with HTTP 400 inline validation error
    gui_resp = _post_invalid_in_gui(
        tmp_path, monkeypatch, "https://example.com/not-a-cve", "https://github.com/psf/requests"
    )
    assert gui_resp.status_code == 400
    assert "NVD" in gui_resp.text


def test_valid_advisory_urls_normalized() -> None:
    nvd = parse_advisory_url("https://nvd.nist.gov/vuln/detail/cve-2018-18074/")
    assert nvd.source_type == "nvd"
    assert nvd.advisory_id == "CVE-2018-18074"

    ghsa = parse_advisory_url("https://github.com/advisories/GHSA-X84V-XCM2-53PG")
    assert ghsa.source_type == "ghsa"
    assert ghsa.advisory_id == "GHSA-x84v-xcm2-53pg"


def test_tc_cve_009_invalid_github_urls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """TC_CVE_009 / R1: Malformed GitHub URLs rejected cleanly in validator, CLI, and GUI."""
    bad_repos = [
        "https://gitlab.com/owner/repo",
        "github.com/onlyowner",
        "https://github.com/psf",
        "https://github.com/psf/requests/issues/1",
        "http://github.com/psf/requests",
        "",
    ]
    for url in bad_repos:
        with pytest.raises(InvalidRepoUrl) as exc_info:
            parse_repo_url(url)
        assert "github.com/<owner>/<repo>" in str(exc_info.value)

    for bad_repo in ("https://gitlab.com/owner/repo", "github.com/onlyowner"):
        rc = cli_main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", bad_repo])
        assert rc != 0
        assert "Traceback" not in capsys.readouterr().err

        gui_resp = _post_invalid_in_gui(
            tmp_path, monkeypatch, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", bad_repo
        )
        assert gui_resp.status_code == 400


def test_r1_repo_url_tree_branch_and_rejections() -> None:
    """R1: Tolerate trailing slash, .git, and /tree/<branch> while rejecting unsafe branches."""
    parsed = parse_repo_url("https://github.com/psf/requests.git/")
    assert parsed.owner == "psf"
    assert parsed.repo == "requests"
    assert parsed.branch is None
    assert parsed.url == "https://github.com/psf/requests"

    branched = parse_repo_url("https://github.com/psf/requests/tree/release/v2")
    assert branched.owner == "psf"
    assert branched.repo == "requests"
    assert branched.branch == "release/v2"
    assert branched.url == "https://github.com/psf/requests"

    with pytest.raises(InvalidRepoUrl):
        parse_repo_url("https://github.com/psf/requests/tree/../secret")


def test_package_name_normalization_and_blob_url() -> None:
    assert normalize_package_name("PyYAML", "PyPI") == "pyyaml"
    assert normalize_package_name("my_pkg.name-1", "PyPI") == "my-pkg-name-1"
    assert normalize_package_name("@Scope/PkgName", "npm") == "@scope/pkgname"
    blob = build_github_blob_url("psf", "requests", "abc1234", "services/api/requirements.txt")
    assert blob == "https://github.com/psf/requests/blob/abc1234/services/api/requirements.txt"
    assert sanitize_filename_part("CVE-2018-18074/../../evil") == "CVE-2018-18074-..-..-evil"
