"""Self-contained canonical HTML report renderer (autoescape ON, zero JS, zero CDN)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from CVE_Tool.models import AssessmentResult
from CVE_Tool.reporting.canonical import CanonicalReport, build_canonical_report

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def render_canonical_html(
    source: CanonicalReport | AssessmentResult | dict[str, Any],
    assessment_id: str = "",
) -> str:
    """Render the self-contained 13-section canonical HTML report."""
    report = source if isinstance(source, CanonicalReport) else build_canonical_report(source, assessment_id=assessment_id)
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"], default_for_string=True),
    )
    template = env.get_template("canonical_report.html")
    return template.render(report=report.to_dict())
