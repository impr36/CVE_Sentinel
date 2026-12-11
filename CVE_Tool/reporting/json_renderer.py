"""Canonical JSON report renderer."""

from __future__ import annotations

import json
from typing import Any

from CVE_Tool.models import AssessmentResult
from CVE_Tool.reporting.canonical import CanonicalReport, build_canonical_report


def render_canonical_json(source: CanonicalReport | AssessmentResult | dict[str, Any], assessment_id: str = "") -> str:
    """Render pretty-printed UTF-8 JSON from the canonical report model with stable key order."""
    report = source if isinstance(source, CanonicalReport) else build_canonical_report(source, assessment_id=assessment_id)
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
