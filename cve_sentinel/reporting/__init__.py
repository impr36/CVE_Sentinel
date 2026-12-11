"""Compatibility alias exposing CVE_Tool.reporting as cve_sentinel.reporting."""

from CVE_Tool.reporting import (
    CANONICAL_SCHEMA_VERSION,
    CanonicalReport,
    build_canonical_report,
    build_download_filename,
    render_canonical_html,
    render_canonical_json,
    render_markdown,
)

__all__ = [
    "CANONICAL_SCHEMA_VERSION",
    "CanonicalReport",
    "build_canonical_report",
    "build_download_filename",
    "render_canonical_json",
    "render_canonical_html",
    "render_markdown",
]
