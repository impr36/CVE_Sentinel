"""Markdown report renderer for CLI output."""

from __future__ import annotations

from typing import Any

from CVE_Tool.models import AssessmentResult
from CVE_Tool.reporting.canonical import CanonicalReport, build_canonical_report


def render_markdown(
    source: CanonicalReport | AssessmentResult | dict[str, Any],
    assessment_id: str = "",
) -> str:
    """Render a clear human-readable Markdown report from the canonical model."""
    report = source if isinstance(source, CanonicalReport) else build_canonical_report(source, assessment_id=assessment_id)
    r = report.to_dict()
    adv = r["advisory"]
    repo = r["repository"]
    assess = r["assessment"]
    meta = r["report_metadata"]
    dims = r["dimensions"]

    adv_id = adv.get("cve_id") or adv.get("ghsa_id") or r["input"].get("advisory_id", "Advisory")
    lines: list[str] = [
        f"# {meta['tool']} Report — {adv_id}",
        "",
        f"- **Generated:** {meta['generated_at']}",
        f"- **Tool Version:** {meta['version']} (Schema {r['schema_version']})",
        f"- **Repository:** {repo.get('owner')}/{repo.get('repo')} @ `{(repo.get('commit_sha') or '')[:7]}`",
        "",
        "## Executive Summary",
        f"- **Outcome:** {assess['outcome']}",
        f"- **Confidence:** {assess['confidence']}",
        f"- **Summary:** {assess['summary']}",
        "",
        "## Four Assessment Dimensions",
        "| Dimension | Status | Rationale |",
        "|---|---|---|",
    ]
    for key in ("package_version", "code_use", "configuration", "overall"):
        d = dims[key]
        lines.append(f"| {d['name']} | {d['status']} | {d['rationale']} |")

    lines.extend([
        "",
        "## Advisory Details & Provenance",
        f"- **Package / Ecosystem:** {adv.get('ecosystem') or 'Unknown'} / {adv.get('package_name') or 'Unmapped'} ({adv.get('mapping_method')})",
        f"- **Affected Ranges:** {', '.join(x.get('raw_range', '') for x in (adv.get('affected_ranges') or []) if x.get('raw_range')) or 'Unspecified'}",
        f"- **Fixed Versions:** {', '.join(adv.get('fixed_versions') or []) or 'None listed'}",
        f"- **Severity / CVSS:** {adv.get('severity') or 'Unknown'} ({adv.get('cvss_score') or 'N/A'})",
        f"- **Sources:** {adv.get('source') or 'N/A'}",
        "",
        "## Dependency Evidence",
        "| Module | Scope | Declared | Resolved | Comparison | Outcome |",
        "|---|---|---|---|---|---|",
    ])
    for v in r["evidence"]["version"]:
        lines.append(
            f"| `{v.get('module_path')}` | {v.get('scope') or '—'} | `{v.get('declared_constraint') or '—'}` | "
            f"`{v.get('resolved_version') or '—'}` | `{v.get('comparison_code')}` | {v.get('outcome')} ({v.get('confidence')}) |"
        )
    if not r["evidence"]["version"]:
        lines.append("| — | — | — | — | — | No target-ecosystem modules |")

    lines.extend(["", "## Decision Trace"])
    for step in r["decision_trace"]:
        lines.append(f"{step['step_number']}. [{step['status'].upper()}] {step['statement']}")

    lines.extend(["", "## Limitations"])
    for lim in r["limitations"]:
        lines.append(f"- {lim}")

    lines.extend(["", "## Recommended Next Steps"])
    for rec in r["recommendations"]:
        lines.append(f"- {rec}")

    lines.extend([
        "",
        "---",
        "*Static analysis only. Not a replacement for a full SCA product.*",
    ])
    return "\n".join(lines) + "\n"
