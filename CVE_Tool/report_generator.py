"""JSON, autoescaped HTML, and printable PDF report generation."""

from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
import re
from typing import Any
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    KeepTogether, HRFlowable,
)

from CVE_Tool.models import AssessmentResult

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _jinja_env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"], default_for_string=True),
    )


def render_json(result: AssessmentResult) -> str:
    """Serialize AssessmentResult as pretty-printed JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_html(result: AssessmentResult) -> str:
    """Render standalone HTML report using Jinja2 autoescaping."""
    env = _jinja_env()
    template = env.get_template("reports.html")
    return template.render(result=result)


def _pdf_safe(value: Any) -> str:
    """Convert values to printable text and escape ReportLab paragraph markup."""
    if value is None:
        text = "Not available"
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = str(value)
    # Built-in PDF fonts are WinAnsi; replace unsupported glyphs safely.
    text = text.encode("latin-1", errors="replace").decode("latin-1")
    return escape(text).replace("\\n", "<br/>")


def _append_pdf_value(story: list, label: str, value: Any, styles, depth: int = 0) -> None:
    """Render nested assessment data as readable headings and key/value rows."""
    if isinstance(value, dict):
        if not value:
            story.append(Paragraph(f"<b>{_pdf_safe(label)}:</b> Not available", styles["BodyText"]))
            return
        if label:
            story.append(Paragraph(_pdf_safe(label), styles["Section" if depth == 0 else "Subsection"]))
        rows = []
        nested = []
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                nested.append((str(key).replace("_", " ").title(), item))
            else:
                rows.append([
                    Paragraph(f"<b>{_pdf_safe(str(key).replace('_', ' ').title())}</b>", styles["Small"]),
                    Paragraph(_pdf_safe(item), styles["Small"]),
                ])
        if rows:
            table = Table(rows, colWidths=[48 * mm, 122 * mm], repeatRows=0, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEF2F7")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5DCE5")),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.extend([table, Spacer(1, 5 * mm)])
        for child_label, child_value in nested:
            _append_pdf_value(story, child_label, child_value, styles, depth + 1)
    elif isinstance(value, list):
        if label:
            story.append(Paragraph(_pdf_safe(label), styles["Section" if depth == 0 else "Subsection"]))
        if not value:
            story.append(Paragraph("None recorded.", styles["BodyText"]))
        for index, item in enumerate(value, 1):
            if isinstance(item, (dict, list)):
                _append_pdf_value(story, f"Item {index}", item, styles, depth + 1)
            else:
                story.append(Paragraph(f"&bull; {_pdf_safe(item)}", styles["BodyText"]))
    else:
        story.append(Paragraph(f"<b>{_pdf_safe(label)}:</b> {_pdf_safe(value)}", styles["BodyText"]))


def render_pdf(result: AssessmentResult) -> bytes:
    """Render a professional, printable PDF report and return its bytes."""
    data = result.to_dict()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=20 * mm, leftMargin=20 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm,
        title="CVE Sentinel Assessment Report",
        author="CVE Sentinel",
    )
    base = getSampleStyleSheet()
    styles = {
        "Title": ParagraphStyle(
            "ReportTitle", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=20, leading=24, alignment=TA_CENTER, textColor=colors.HexColor("#17365D"),
            spaceAfter=5 * mm,
        ),
        "Subtitle": ParagraphStyle(
            "ReportSubtitle", parent=base["Normal"], alignment=TA_CENTER,
            fontSize=9, textColor=colors.HexColor("#526174"), spaceAfter=8 * mm,
        ),
        "Section": ParagraphStyle(
            "ReportSection", parent=base["Heading2"], fontSize=13, leading=16,
            textColor=colors.HexColor("#17365D"), spaceBefore=5 * mm, spaceAfter=2 * mm,
        ),
        "Subsection": ParagraphStyle(
            "ReportSubsection", parent=base["Heading3"], fontSize=10, leading=13,
            textColor=colors.HexColor("#315A85"), spaceBefore=3 * mm, spaceAfter=2 * mm,
        ),
        "BodyText": ParagraphStyle(
            "ReportBody", parent=base["BodyText"], fontSize=8.5, leading=12,
            spaceAfter=2 * mm, wordWrap="CJK",
        ),
        "Small": ParagraphStyle(
            "ReportSmall", parent=base["BodyText"], fontSize=7.5, leading=10,
            wordWrap="CJK",
        ),
    }

    advisory = data.get("advisory", {}) if isinstance(data, dict) else {}
    advisory_id = (
        advisory.get("cve_id") or advisory.get("ghsa_id")
        if isinstance(advisory, dict) else None
    )
    story = [
        Paragraph("CVE Sentinel", styles["Title"]),
        Paragraph("Vulnerability Relevance Assessment Report", styles["Subtitle"]),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#9FB3C8")),
        Spacer(1, 4 * mm),
    ]
    if advisory_id:
        story.append(Paragraph(f"Advisory: {_pdf_safe(advisory_id)}", styles["Subsection"]))

    # Keep the report aligned with the exact data serialized to JSON.
    preferred_order = [
        "summary", "advisory", "input", "repository", "dependencies",
        "modules", "evidence", "reasoning_trail", "limitations",
    ]
    if isinstance(data, dict):
        keys = [key for key in preferred_order if key in data]
        keys.extend(key for key in data if key not in keys)
        for key in keys:
            _append_pdf_value(story, str(key).replace("_", " ").title(), data[key], styles)
    else:
        _append_pdf_value(story, "Assessment", data, styles)

    def add_page_number(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(20 * mm, 10 * mm, "CVE Sentinel - Assessment Report")
        canvas.drawRightString(A4[0] - 20 * mm, 10 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    return buffer.getvalue()


def default_report_stem(result: AssessmentResult) -> str:
    """Build a safe filename stem '<CVE_OR_GHSA>_<repo>'."""
    adv_id = result.advisory.cve_id or result.advisory.ghsa_id or result.input.get("advisory_id", "advisory")
    repo = result.repository.get("repo", "repository")
    raw = f"{adv_id}_{repo}"
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw)


def write_reports(
    result: AssessmentResult,
    out_dir: str | Path,
    filename_stem: str | None = None,
) -> tuple[Path, Path]:
    """Write JSON, HTML, and PDF reports; return (json_path, html_path) for compatibility."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    stem = filename_stem or default_report_stem(result)

    json_path = target_dir / f"{stem}.json"
    html_path = target_dir / f"{stem}.html"
    pdf_path = target_dir / f"{stem}.pdf"

    json_path.write_text(render_json(result), encoding="utf-8")
    html_path.write_text(render_html(result), encoding="utf-8")
    pdf_path.write_bytes(render_pdf(result))
    return json_path, html_path
