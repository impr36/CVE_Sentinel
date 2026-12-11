"""Tests for full pipeline execution, CLI subcommand `assess`, JSON schema, and canonical reports (R12)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import requests

from CVE_Tool.__main__ import main
from CVE_Tool.models import RateLimited, RepoNotFound
from CVE_Tool.pipeline import assess
from CVE_Tool.reporting import render_canonical_html, render_canonical_json, render_markdown
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    advisory_from_ghsa_fixture,
    load_json_fixture,
    load_text_fixture,
)


def test_cli_exit_codes_validation_and_failures(tmp_path: Path, capsys) -> None:
    """Verify legacy positional CLI exit codes 2, 3, and 4."""
    code_adv = main(["https://example.com/not-a-cve", "https://github.com/psf/requests", "--out", str(tmp_path)])
    assert code_adv == 2
    assert list(tmp_path.iterdir()) == []

    code_repo = main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://gitlab.com/psf/requests", "--out", str(tmp_path)])
    assert code_repo == 3

    with patch("CVE_Tool.__main__.assess", side_effect=RepoNotFound("not found or private")):
        code_404 = main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/psf/missing"])
    assert code_404 == 3

    with patch("CVE_Tool.__main__.assess", side_effect=RateLimited("rate limited", reset_at="2026-12-11 15:00:00 UTC")):
        code_rl = main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/psf/requests"])
    assert code_rl == 4

    with patch("CVE_Tool.advisory_service.requests.get", side_effect=requests.Timeout("timeout")):
        code_to = main(["https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/psf/requests"])
    assert code_to == 4
    assert "Traceback" not in capsys.readouterr().err


def test_pipeline_writes_json_and_html_reports(tmp_path: Path) -> None:
    repo_fixture = load_json_fixture("repositories/sample_py_repo.json")
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    files = {
        "pyproject.toml": load_text_fixture("manifest/pyproject_poetry.toml"),
        "poetry.lock": load_text_fixture("manifest/poetry_requests_2191.lock"),
        **repo_fixture["files"],
    }

    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/sample-py-app",
        out_dir=tmp_path,
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            files=files,
            owner=repo_fixture["owner"],
            repo=repo_fixture["repo"],
            commit_sha=repo_fixture["commit_sha"],
        ),
    )
    assert res.summary.outcome == "Likely affected"
    json_path = tmp_path / "CVE-2018-18074_sample-py-app.json"
    html_path = tmp_path / "CVE-2018-18074_sample-py-app.html"
    assert json_path.is_file()
    assert html_path.is_file()

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["summary"]["outcome"] == "Likely affected"
    assert parsed["evidence"]["code_use"][0]["file_path"] == "src/app.py"


def test_r12_canonical_reports_schema_and_cli_assess(tmp_path: Path) -> None:
    """R12: CLI assess subcommand, JSON Schema conformance, 13 HTML sections, XSS escape, Markdown."""
    schema_path = Path(__file__).resolve().parent.parent / "docs" / "report.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    adv.description = "XSS check <script>alert(1)</script> in advisory description."
    res = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/sample-py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "pyproject.toml": load_text_fixture("manifest/pyproject_poetry.toml"),
                "poetry.lock": load_text_fixture("manifest/poetry_requests_2191.lock"),
                "src/app.py": "import requests\n",
            }
        ),
    )

    canonical_dict = json.loads(render_canonical_json(res))
    for req_key in schema["required"]:
        assert req_key in canonical_dict
    assert canonical_dict["assessment"]["outcome"] in schema["properties"]["assessment"]["properties"]["outcome"]["enum"]
    assert canonical_dict["assessment"]["confidence"] in schema["properties"]["assessment"]["properties"]["confidence"]["enum"]
    assert set(canonical_dict["dimensions"].keys()) == {"package_version", "code_use", "configuration", "overall"}

    html = render_canonical_html(res)
    for idx in range(1, 14):
        assert f"{idx}." in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    md = render_markdown(res)
    assert "# CVE Sentinel Report" in md
    assert "Likely affected" in md

    # CLI `assess` subcommand exit codes 0, 2, 3
    with patch("CVE_Tool.__main__.assess", return_value=res):
        rc_ok = main(["assess", "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/sample-py-app", "--format", "all", "--output-dir", str(tmp_path)])
    assert rc_ok == 0
    assert (tmp_path / "CVE-2018-18074_sample-py-app.json").is_file()
    assert (tmp_path / "CVE-2018-18074_sample-py-app.html").is_file()
    assert (tmp_path / "CVE-2018-18074_sample-py-app.md").is_file()

    assert main(["assess", "https://bad.example/x", "https://github.com/acme/app"]) == 2
    with patch("CVE_Tool.__main__.assess", side_effect=RateLimited("rate limited")):
        assert main(["assess", "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/app"]) == 3
