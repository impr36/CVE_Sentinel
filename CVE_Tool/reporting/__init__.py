"""Canonical reporting package for JSON, standalone HTML, and Markdown outputs."""

from CVE_Tool.reporting.canonical import (
    CANONICAL_SCHEMA_VERSION,
    CanonicalReport,
    build_canonical_report,
    build_download_filename,
)
from CVE_Tool.reporting.html_renderer import render_canonical_html
from CVE_Tool.reporting.json_renderer import render_canonical_json
from CVE_Tool.reporting.markdown_renderer import render_markdown

__all__ = [
    "CANONICAL_SCHEMA_VERSION",
    "CanonicalReport",
    "build_canonical_report",
    "build_download_filename",
    "render_canonical_json",
    "render_canonical_html",
    "render_markdown",
]
