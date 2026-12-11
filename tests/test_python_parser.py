"""Tests for Python manifest and lockfile parsers (R5)."""

from __future__ import annotations

import pytest

from CVE_Tool.models import ManifestParseError
from CVE_Tool.parser.python_parser import (
    parse_pipfile,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_setup_cfg,
    parse_setup_py,
)
from tests.conftest import load_text_fixture


def test_parse_requirements_txt_variants() -> None:
    content = """
    # Comment line
    requests[security]>=2.18.0,<3  # inline comment
    PyYAML==5.3.1
    urllib3
    flask @ git+https://github.com/pallets/flask.git
    -r base.txt
    """
    records, notes = parse_requirements_txt(content, "requirements.txt", "https://github.com/a/b/blob/sha/requirements.txt")
    assert len(records) == 4
    by_norm = {r.normalized_name: r for r in records}

    assert by_norm["requests"].declared_constraint == ">=2.18.0,<3"
    assert by_norm["requests"].version_kind == "declared"
    assert by_norm["pyyaml"].package_name == "PyYAML"
    assert by_norm["pyyaml"].resolved_version == "5.3.1"
    assert by_norm["pyyaml"].version_kind == "resolved"
    assert by_norm["urllib3"].is_unpinned is True
    assert by_norm["urllib3"].version_kind == "unknown"
    assert by_norm["flask"].is_unparseable is True
    assert len(notes) == 1


def test_parse_pyproject_and_poetry_lock() -> None:
    toml_text = load_text_fixture("manifest/pyproject_poetry.toml")
    lock_text = load_text_fixture("manifest/poetry_requests_2191.lock")

    recs = parse_pyproject_toml(toml_text, "pyproject.toml", "https://github.com/a/b/blob/sha/pyproject.toml")
    assert len(recs) == 1
    assert recs[0].normalized_name == "requests"
    assert recs[0].declared_constraint == "^2.19"
    assert recs[0].scope == "runtime"

    locked = parse_poetry_lock(lock_text, "poetry.lock")
    assert locked["requests"] == ("requests", "2.19.1")


def test_r5_extended_manifests_and_static_setup() -> None:
    """R5: Pipfile, Pipfile.lock, setup.cfg, and static AST setup.py (never executed)."""
    pipfile = '[packages]\nrequests = ">=2.18"\n[dev-packages]\npytest = "*"\n'
    pf_recs = parse_pipfile(pipfile, "Pipfile", "https://github.com/a/b/blob/sha/Pipfile")
    assert {r.normalized_name: r.scope for r in pf_recs} == {"requests": "runtime", "pytest": "dev"}

    pf_lock = '{"default": {"requests": {"version": "==2.19.1"}}}'
    locked = parse_pipfile_lock(pf_lock, "Pipfile.lock")
    assert locked["requests"] == ("requests", "2.19.1")

    setup_cfg = "[options]\ninstall_requires =\n    requests>=2.19\n[options.extras_require]\ndev =\n    pytest>=8.0\n"
    cfg_recs = parse_setup_cfg(setup_cfg, "setup.cfg", "https://github.com/a/b/blob/sha/setup.cfg")
    assert {r.normalized_name: r.scope for r in cfg_recs} == {"requests": "runtime", "pytest": "dev"}

    # Malicious side effect must NEVER execute when parsing setup.py statically
    setup_py = (
        "raise RuntimeError('MUST NOT EXECUTE')\n"
        "from setuptools import setup\n"
        "setup(name='demo', install_requires=['requests==2.19.1'], extras_require={'dev': ['pytest']})\n"
    )
    py_recs, notes = parse_setup_py(setup_py, "setup.py", "https://github.com/a/b/blob/sha/setup.py")
    assert len(py_recs) == 2
    assert py_recs[0].resolved_version == "2.19.1"
    assert any("ast" in n.lower() for n in notes)


def test_tc_cve_014_malformed_poetry_lock() -> None:
    """TC_CVE_014 Case B: Malformed poetry.lock raises ManifestParseError cleanly."""
    with pytest.raises(ManifestParseError) as exc_info:
        parse_poetry_lock("[[package\nname = 'broken", "poetry.lock")
    assert "poetry.lock" in exc_info.value.file_path
