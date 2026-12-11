"""Compatibility alias package exposing CVE_Tool as cve_sentinel."""

from CVE_Tool import TOOL_NAME, __version__
from CVE_Tool.pipeline import assess

__all__ = ["TOOL_NAME", "__version__", "assess"]
