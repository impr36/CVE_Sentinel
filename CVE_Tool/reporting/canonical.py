"""Canonical report model and builders shared across JSON, HTML, and Markdown renderers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from CVE_Tool import TOOL_NAME, __version__
from CVE_Tool.models import AssessmentResult
from CVE_Tool.validators import sanitize_filename_part

CANONICAL_SCHEMA_VERSION = "1.0.0"


@dataclass
class CanonicalReport:
    """Single canonical report model serialized into JSON, HTML, and Markdown."""

    schema_version: str
    report_metadata: dict[str, Any]
    input: dict[str, Any]
    advisory: dict[str, Any]
    repository: dict[str, Any]
    dimensions: dict[str, Any]
    assessment: dict[str, Any]
    evidence: dict[str, Any]
    decision_trace: list[dict[str, Any]]
    limitations: list[str]
    recommendations: list[str]
    warnings: list[str]
    api_usage: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return ordered canonical dictionary representation."""
        return {
            "schema_version": self.schema_version,
            "report_metadata": self.report_metadata,
            "input": self.input,
            "advisory": self.advisory,
            "repository": self.repository,
            "dimensions": self.dimensions,
            "assessment": self.assessment,
            "evidence": self.evidence,
            "decision_trace": self.decision_trace,
            "limitations": self.limitations,
            "recommendations": self.recommendations,
            "warnings": self.warnings,
            "api_usage": self.api_usage,
        }


def _to_plain(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    return value


def build_canonical_report(
    result: AssessmentResult | dict[str, Any],
    assessment_id: str = "",
) -> CanonicalReport:
    """Convert an AssessmentResult (or persisted dict) into the canonical report model."""
    data = result.to_dict() if isinstance(result, AssessmentResult) else dict(result)
    summary = data.get("summary") or {}
    advisory = dict(data.get("advisory") or {})
    repo = dict(data.get("repository") or {})
    inp = dict(data.get("input") or {})
    evidence = dict(data.get("evidence") or {})
    dims_raw = dict(data.get("dimensions") or {})

    # Ensure all four canonical dimensions exist even for older persisted dicts
    def _dim_or_default(key: str, default_name: str, default_status: str, default_rationale: str) -> dict[str, Any]:
        d = _to_plain(dims_raw.get(key))
        if isinstance(d, dict) and "status" in d:
            return {
                "name": d.get("name", default_name),
                "status": d.get("status", default_status),
                "rationale": d.get("rationale", default_rationale),
                "evidence": d.get("evidence", []),
            }
        return {
            "name": default_name,
            "status": default_status,
            "rationale": default_rationale,
            "evidence": [],
        }

    dimensions = {
        "package_version": _dim_or_default(
            "package_version",
            "Package / Version Applicability",
            "Evaluated",
            summary.get("principal_reason", ""),
        ),
        "code_use": _dim_or_default(
            "code_use",
            "Code-Use Evidence",
            "Inspected" if evidence.get("code_use") else "No import matched",
            "Bounded static source scan.",
        ),
        "configuration": _dim_or_default(
            "configuration",
            "Configuration Evidence",
            "Inspected" if evidence.get("configuration") else "No conditions stated",
            "Bounded static configuration inspection.",
        ),
        "overall": _dim_or_default(
            "overall",
            "Overall Assessment",
            f"{summary.get('outcome', 'Unable to determine')} ({summary.get('confidence', 'Low')})",
            summary.get("principal_reason", ""),
        ),
    }

    trace_raw = data.get("reasoning_trail") or []
    decision_trace: list[dict[str, Any]] = []
    for idx, step in enumerate(trace_raw, start=1):
        s = _to_plain(step)
        if isinstance(s, dict):
            decision_trace.append(
                {
                    "step_number": int(s.get("step_number", idx)),
                    "rule_id": str(s.get("rule_id") or ""),
                    "status": str(s.get("status") or "info"),
                    "statement": str(s.get("statement") or ""),
                    "evidence_urls": list(s.get("evidence_urls") or []),
                }
            )

    classification = dict(data.get("test_case_classification") or {})
    if not classification:
        classification = {
            "scenario": "general_assessment",
            "rule": "Deterministic rule table evaluation",
        }

    return CanonicalReport(
        schema_version=CANONICAL_SCHEMA_VERSION,
        report_metadata={
            "tool": data.get("tool") or TOOL_NAME,
            "version": data.get("version") or __version__,
            "generated_at": data.get("generated_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "assessment_id": assessment_id,
        },
        input=inp,
        advisory=advisory,
        repository=repo,
        dimensions=dimensions,
        assessment={
            "outcome": summary.get("outcome", "Unable to determine"),
            "confidence": summary.get("confidence", "Low"),
            "summary": summary.get("principal_reason", ""),
            "test_case_classification": classification,
        },
        evidence={
            "version": list(evidence.get("version") or []),
            "code_use": list(evidence.get("code_use") or []),
            "configuration": list(evidence.get("configuration") or []),
            "conflicts": list(evidence.get("conflicts") or []),
            "modules": list(evidence.get("modules") or []),
        },
        decision_trace=decision_trace,
        limitations=list(data.get("limitations") or []),
        recommendations=list(data.get("recommendations") or []),
        warnings=list(data.get("warnings") or []) + list(data.get("errors") or []),
        api_usage=dict(data.get("api_usage") or {}),
    )


def build_download_filename(
    report: CanonicalReport | dict[str, Any],
    ext: str,
) -> str:
    """Build sanitized download filename: cve-sentinel_<CVE-ID>_<owner>-<repo>_<YYYYMMDD-HHMMSS>.<ext>."""
    data = report.to_dict() if isinstance(report, CanonicalReport) else report
    advisory = data.get("advisory") or {}
    inp = data.get("input") or {}
    repo = data.get("repository") or {}
    meta = data.get("report_metadata") or {}

    cve_part = sanitize_filename_part(
        str(advisory.get("cve_id") or advisory.get("ghsa_id") or inp.get("advisory_id") or "advisory"),
        "advisory",
    )
    owner_part = sanitize_filename_part(str(repo.get("owner") or inp.get("owner") or "owner"), "owner")
    repo_part = sanitize_filename_part(str(repo.get("repo") or inp.get("repo") or "repo"), "repo")

    ts_raw = str(meta.get("generated_at") or "")
    try:
        dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
    except ValueError:
        dt = datetime.now(timezone.utc)
    ts_part = dt.strftime("%Y%m%d-%H%M%S")
    ext_part = sanitize_filename_part(ext.lstrip("."), "json")

    return f"cve-sentinel_{cve_part}_{owner_part}-{repo_part}_{ts_part}.{ext_part}"
