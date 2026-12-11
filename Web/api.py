"""API endpoints for health checks and canonical report downloads."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from Web.schemas import HealthResponse
from Web.services.assessment_service import get_download_payload

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return simple liveness status for automated tests."""
    return HealthResponse(status="ok")


def _serve_report(result_id: str, ext: str, media_type: str) -> Response:
    payload = get_download_payload(result_id, ext)
    if payload is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    content, filename = payload
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/assessment/{result_id}/report.json")
@router.get("/results/{result_id}/report.json")
def download_json_report(result_id: str) -> Response:
    """Download a persisted canonical JSON report as an attachment."""
    return _serve_report(result_id, "json", "application/json; charset=utf-8")


@router.get("/assessment/{result_id}/report.html")
@router.get("/results/{result_id}/report.html")
def download_html_report(result_id: str) -> Response:
    """Download a persisted self-contained HTML report as an attachment."""
    return _serve_report(result_id, "html", "text/html; charset=utf-8")
