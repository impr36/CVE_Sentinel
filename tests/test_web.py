"""Tests for the FastAPI Web GUI (/assessment/{id}, downloads, security, history pagination/filtering)."""

from __future__ import annotations

from pathlib import Path
import re
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from CVE_Tool.models import RateLimited, RepoNotFound
from CVE_Tool.pipeline import assess
from tests.conftest import (
    FakeAdvisoryService,
    FakeGitHubService,
    advisory_from_ghsa_fixture,
    load_text_fixture,
)
from Web import config as web_config
from Web.app import create_app
from Web.services import assessment_service


@pytest.fixture()
def web_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(web_config, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(assessment_service, "REPORTS_DIR", tmp_path)
    app = create_app()
    return TestClient(app)


def _sample_result(xss_desc: bool = False, cve_id: str = "CVE-2018-18074"):
    adv = advisory_from_ghsa_fixture("advisories/ghsa_cve_2018_18074.json")
    adv.cve_id = cve_id
    if xss_desc:
        adv.description = "Untrusted <script>alert(1)</script> advisory text."
    return assess(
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


def _get_csrf_token(client: TestClient) -> str:
    resp = client.get("/")
    assert resp.status_code == 200
    marker = 'name="csrf_token" value="'
    start = resp.text.index(marker) + len(marker)
    end = resp.text.index('"', start)
    return resp.text[start:end]


def test_tc_cve_026_form_and_health(web_client: TestClient) -> None:
    """TC_CVE_026: Home page renders labelled inputs, 4-step strip, and /health returns ok."""
    health = web_client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    home = web_client.get("/")
    assert home.status_code == 200
    assert 'name="advisory_url"' in home.text
    assert 'name="repo_url"' in home.text
    assert "Fetch advisory" in home.text
    assert "/static/css/app.css" in home.text


def test_tc_cve_027_invalid_input_preserves_values(web_client: TestClient) -> None:
    """TC_CVE_027: Invalid advisory URL returns 400 inline error and does not call assess()."""
    token = _get_csrf_token(web_client)
    with patch("Web.services.assessment_service.assess") as mock_assess:
        resp = web_client.post(
            "/assess",
            data={
                "advisory_url": "https://example.com/x",
                "repo_url": "https://github.com/psf/requests",
                "csrf_token": token,
            },
        )
    assert resp.status_code == 400
    mock_assess.assert_not_called()
    assert "https://example.com/x" in resp.text
    assert "Unsupported advisory host" in resp.text


def test_tc_cve_028_valid_mocked_run_and_downloads(web_client: TestClient) -> None:
    """TC_CVE_028: Valid POST redirects 303 to /assessment/{id} with canonical JSON/HTML downloads."""
    token = _get_csrf_token(web_client)
    result = _sample_result()

    with patch("Web.services.assessment_service.assess", return_value=result):
        post_resp = web_client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/py-app",
                "csrf_token": token,
            },
            follow_redirects=False,
        )
    assert post_resp.status_code == 303
    location = post_resp.headers["location"]
    assert location.startswith("/assessment/")
    result_id = location.split("/")[-1]

    page = web_client.get(location)
    assert page.status_code == 200
    assert "LIKELY AFFECTED" in page.text
    assert "Confidence: <strong>High</strong>" in page.text
    assert "Assessment Breakdown" in page.text
    assert "Decision Trace" in page.text
    assert "https://github.com/acme/py-app/blob/" in page.text

    dl_json = web_client.get(f"/assessment/{result_id}/report.json")
    assert dl_json.status_code == 200
    cd_json = dl_json.headers.get("content-disposition", "")
    assert re.search(r'attachment; filename="cve-sentinel_CVE-2018-18074_acme-py-app_\d{8}-\d{6}\.json"', cd_json)
    assert dl_json.json()["assessment"]["outcome"] == "Likely affected"
    assert dl_json.json()["schema_version"] == "1.0.0"

    dl_html = web_client.get(f"/assessment/{result_id}/report.html")
    assert dl_html.status_code == 200
    cd_html = dl_html.headers.get("content-disposition", "")
    assert re.search(r'attachment; filename="cve-sentinel_CVE-2018-18074_acme-py-app_\d{8}-\d{6}\.html"', cd_html)
    assert "10. Test-Case Classification" in dl_html.text


def test_tc_cve_029_security_controls(web_client: TestClient) -> None:
    """TC_CVE_029: XSS escaping, path traversal block, CSRF check, Host check, and headers."""
    token = _get_csrf_token(web_client)
    with patch("Web.services.assessment_service.assess", return_value=_sample_result(xss_desc=True)):
        r = web_client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/py-app",
                "csrf_token": token,
            },
            follow_redirects=True,
        )
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text

    assert web_client.get("/assessment/..%2Fsecret").status_code == 404

    no_csrf = web_client.post(
        "/assess",
        data={
            "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
            "repo_url": "https://github.com/acme/py-app",
            "csrf_token": "wrong-token",
        },
    )
    assert no_csrf.status_code == 403

    assert web_client.get("/", headers={"Host": "evil.example"}).status_code == 400

    home = web_client.get("/")
    assert "default-src 'self'" in home.headers.get("content-security-policy", "")
    assert home.headers.get("x-content-type-options") == "nosniff"
    assert home.headers.get("referrer-policy") == "no-referrer"


def test_tc_cve_030_history_filter_pagination_and_error_mapping(web_client: TestClient) -> None:
    """TC_CVE_030: History search, outcome filter, 20/page pagination, clear modal, and error pages."""
    token = _get_csrf_token(web_client)

    results = []
    for idx in range(22):
        r = _sample_result(cve_id=f"CVE-2026-{1000 + idx:04d}")
        r.generated_at = f"2026-12-11T10:{idx:02d}:00Z"
        if idx == 0:
            r.summary.outcome = "Likely not affected"
        results.append(r)

    with patch("Web.services.assessment_service.assess", side_effect=results):
        for _ in range(22):
            web_client.post(
                "/assess",
                data={
                    "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                    "repo_url": "https://github.com/acme/py-app",
                    "csrf_token": token,
                },
                follow_redirects=False,
            )

    hist_p1 = web_client.get("/history")
    assert hist_p1.status_code == 200
    assert "Page 1 of 2" in hist_p1.text
    assert "CVE-2026-1021" in hist_p1.text

    hist_p2 = web_client.get("/history?page=2")
    assert hist_p2.status_code == 200
    assert "Page 2 of 2" in hist_p2.text
    assert "CVE-2026-1000" in hist_p2.text

    filtered = web_client.get("/history?outcome=Likely+not+affected&q=CVE-2026-1000")
    assert filtered.status_code == 200
    assert "Assessment History (1)" in filtered.text

    cleared = web_client.post("/history/clear", data={"csrf_token": token}, follow_redirects=True)
    assert cleared.status_code == 200
    assert "Assessment History (0)" in cleared.text

    about = web_client.get("/about")
    assert about.status_code == 200
    assert "Four-Dimension Combination Rules" in about.text
    assert "Test-Case Matrix" in about.text

    with patch("Web.services.assessment_service.assess", side_effect=RepoNotFound("Repository not found or private.")):
        err_404 = web_client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/missing",
                "csrf_token": token,
            },
        )
    assert err_404.status_code == 404
    assert "Repository not found" in err_404.text

    with patch(
        "Web.services.assessment_service.assess",
        side_effect=RateLimited("rate limited", service="GitHub", reset_at="2026-12-11 15:00:00 UTC"),
    ):
        err_429 = web_client.post(
            "/assess",
            data={
                "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
                "repo_url": "https://github.com/acme/py-app",
                "csrf_token": token,
            },
        )
    assert err_429.status_code == 429
    assert "2026-12-11 15:00:00 UTC" in err_429.text
    assert "GITHUB_TOKEN" in err_429.text
