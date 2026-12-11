"""Reporting tests TC_CVE_029 (JSON/HTML sections + escaping) and TC_CVE_030 (live E2E)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from CVE_Tool.pipeline import assess
from CVE_Tool.report_generator import render_html, render_json
from CVE_Tool.reporting import render_canonical_html, render_canonical_json, render_markdown
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    advisory_from_ghsa_fixture,
    load_text_fixture,
    verify_cli_and_gui_output,
)


def test_tc_cve_029_sections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC_CVE_029: JSON and HTML contain all required sections with file links and XSS escaping."""
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    adv.description = "Malicious advisory text <script>alert(1)</script> end."

    result = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/acme/py-app",
        advisory_service=FakeAdvisoryService(adv),
        github_service=FakeGitHubService(
            {
                "pyproject.toml": load_text_fixture("manifest/pyproject_poetry.toml"),
                "poetry.lock": load_text_fixture("manifest/poetry_requests_2191.lock"),
                "src/app.py": "import requests\n",
            }
        ),
    )

    data = json.loads(render_json(result))
    for key in ("summary", "advisory", "evidence", "reasoning_trail", "limitations"):
        assert key in data

    html = render_html(result)
    for section_title in (
        "1. The Four Assessment Layers",
        "2. Advisory Details",
        "3. Repository Evidence",
        "4. Reasoning Trail",
        "5. Assumptions &amp; Limitations",
    ):
        assert section_title in html
    assert "https://github.com/acme/py-app/blob/" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    # Also verify canonical report renderers & GUI result page
    can_json = json.loads(render_canonical_json(result))
    assert can_json["schema_version"] == "1.0.0"
    can_html = render_canonical_html(result)
    assert "10. Test-Case Classification" in can_html
    assert "<script>alert(1)</script>" not in can_html
    assert "# CVE Sentinel Report" in render_markdown(result)

    _, gui_html = verify_cli_and_gui_output(
        result, "https://nvd.nist.gov/vuln/detail/CVE-2018-18074", "https://github.com/acme/py-app", tmp_path, monkeypatch
    )
    assert "<script>alert(1)</script>" not in gui_html
    assert "https://github.com/acme/py-app/blob/" in gui_html


@pytest.mark.live
def test_tc_cve_030_live_end_to_end(tmp_path: Path) -> None:
    """TC_CVE_030: Live remote analysis against a real public GitHub repository (no clone)."""
    result = assess(
        "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
        "https://github.com/psf/requests",
        out_dir=tmp_path,
    )
    assert result.summary.outcome in {
        "Likely affected",
        "Likely not affected",
        "Potentially affected",
        "Unable to determine",
    }
    assert result.summary.confidence in {"High", "Medium", "Low"}
    assert len(list(tmp_path.glob("*.json"))) == 1
    assert len(list(tmp_path.glob("*.html"))) == 1
