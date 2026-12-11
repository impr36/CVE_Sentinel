"""Tests for bounded static code-use and configuration evidence inspection (R9)."""

from __future__ import annotations

from CVE_Tool.evidence_analyzer import inspect_code_use_evidence, inspect_configuration_evidence
from CVE_Tool.models import Advisory, AdvisoryCondition, DependencyRecord


def test_code_use_detects_direct_and_alias_imports() -> None:
    files = {
        "src/app.py": "import os\nimport yaml\nfrom requests import Session\n",
        "tests/test_app.py": "import requests\n",
    }
    ev = inspect_code_use_evidence(
        paths=list(files.keys()),
        module_path=".",
        ecosystem="PyPI",
        package_name="PyYAML",
        normalized_name="pyyaml",
        owner="acme",
        repo="demo",
        commit_sha="deadbeef1234567",
        fetch_file=files.__getitem__,
    )
    assert len(ev) == 1
    assert ev[0].file_path == "src/app.py"
    assert ev[0].line_number == 2
    assert ev[0].matched_symbol == "yaml"
    assert ev[0].match_scope == "package_only"


def test_r9_vulnerable_symbol_and_config_condition_matching() -> None:
    """R9: Distinguishes vulnerable_symbol vs package_only and evaluates config files against conditions."""
    files = {
        "src/app.py": "import requests\nsess = requests.Session()\nsess.rebuild_proxies({}, {})\n",
        "Dockerfile": "FROM python:3.11-slim\n",
        "config/settings.py": "FEATURE_PROXY_AUTH = True\n",
    }
    code_ev = inspect_code_use_evidence(
        paths=list(files.keys()),
        module_path=".",
        ecosystem="PyPI",
        package_name="requests",
        normalized_name="requests",
        owner="acme",
        repo="demo",
        commit_sha="abc1234",
        fetch_file=files.__getitem__,
        affected_symbols=["rebuild_proxies"],
    )
    scopes = {c.match_scope for c in code_ev}
    assert "package_only" in scopes
    assert "vulnerable_symbol" in scopes

    adv = Advisory(
        cve_id="CVE-2023-32681",
        conditions=[
            AdvisoryCondition(description="Only affects applications running on Windows.", kind="platform", verifiable=True),
            AdvisoryCondition(description="Triggered when `FEATURE_PROXY_AUTH` is enabled.", kind="configuration", verifiable=True),
            AdvisoryCondition(description="Only affects complex external proxy chains.", kind="configuration", verifiable=False),
        ],
    )
    cfg_ev = inspect_configuration_evidence(
        advisory=adv,
        matching_records=[],
        repo_paths=list(files.keys()),
        owner="acme",
        repo="demo",
        commit_sha="abc1234",
        fetch_file=files.__getitem__,
    )
    by_cond = {c.condition: c for c in cfg_ev}
    assert by_cond["Only affects applications running on Windows."].status == "contradicted"
    assert by_cond["Triggered when `FEATURE_PROXY_AUTH` is enabled."].status == "confirmed"
    assert by_cond["Only affects complex external proxy chains."].status == "unverified"


def test_configuration_evidence_records_unverified_conditions_and_markers() -> None:
    adv = Advisory(
        cve_id="CVE-2018-18074",
        conditions=[AdvisoryCondition(description="Only affects macOS keychain.", kind="platform", verifiable=True)],
    )
    rec = DependencyRecord(
        module_path=".",
        ecosystem="PyPI",
        package_name="requests",
        normalized_name="requests",
        source_file="requirements.txt",
        source_url="https://github.com/acme/demo/blob/abc/requirements.txt",
        environment_marker="sys_platform == 'win32'",
    )
    files = {"Dockerfile": "FROM python:3.11-slim\n"}
    cfg = inspect_configuration_evidence(
        advisory=adv,
        matching_records=[rec],
        repo_paths=list(files.keys()),
        owner="acme",
        repo="demo",
        commit_sha="abc",
        fetch_file=files.__getitem__,
    )
    assert len(cfg) == 2
    assert all(item.status == "unverified" for item in cfg)
