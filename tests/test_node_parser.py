"""Tests for Node.js package.json, package-lock.json, and npm-shrinkwrap.json parsers (R5)."""

from __future__ import annotations

import pytest

from CVE_Tool.models import ManifestParseError
from CVE_Tool.parser.node_parser import (
    parse_package_json,
    parse_package_lock_full,
    parse_package_lock_json,
)
from tests.conftest import load_text_fixture


def test_parse_package_json_and_lockfile_v3() -> None:
    pkg_text = load_text_fixture("manifest/package_lodash.json")
    lock_text = load_text_fixture("manifest/package_lock_v3_lodash.json")

    recs = parse_package_json(pkg_text, "package.json", "https://github.com/a/b/blob/sha/package.json")
    assert len(recs) == 1
    assert recs[0].package_name == "lodash"
    assert recs[0].declared_constraint == "^4.17.15"
    assert recs[0].scope == "runtime"

    locked = parse_package_lock_json(lock_text, "package-lock.json")
    assert locked["lodash"] == ("lodash", "4.17.20")


def test_parse_package_lock_skips_nested_transitive_in_top_level() -> None:
    lock_v3 = """
    {
      "lockfileVersion": 3,
      "packages": {
        "node_modules/express": { "version": "4.18.2" },
        "node_modules/express/node_modules/minimist": { "version": "0.0.8" }
      }
    }
    """
    locked = parse_package_lock_json(lock_v3, "package-lock.json")
    assert "express" in locked
    assert "minimist" not in locked

    top, all_pkgs = parse_package_lock_full(lock_v3, "npm-shrinkwrap.json")
    assert "minimist" not in top
    assert all_pkgs["minimist"] == ("minimist", "0.0.8")


def test_tc_cve_014_malformed_package_json() -> None:
    """TC_CVE_014 Case A: Truncated package.json raises ManifestParseError."""
    with pytest.raises(ManifestParseError) as exc_info:
        parse_package_json('{ "dependencies": { "lodash":', "package.json", "https://github.com/a/b/blob/sha/package.json")
    assert "package.json" in exc_info.value.file_path
