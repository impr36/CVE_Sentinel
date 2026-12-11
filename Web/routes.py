"""HTML page routes for the CVE Sentinel Web interface."""

from __future__ import annotations

import logging
import secrets
import uuid

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, FileSystemLoader, select_autoescape

from CVE_Tool.models import (
    OUTCOME_LIKELY_AFFECTED,
    OUTCOME_LIKELY_NOT_AFFECTED,
    OUTCOME_POTENTIALLY_AFFECTED,
    OUTCOME_UNABLE_TO_DETERMINE,
    InvalidAdvisoryUrl,
    InvalidRepoUrl,
    RateLimited,
    RepoNotFound,
    ServiceUnavailable,
)
from CVE_Tool.reporting import build_canonical_report
from CVE_Tool.validators import parse_advisory_url, parse_repo_url
from Web.config import (
    APP_NAME,
    APP_VERSION,
    CORE_TEMPLATES_DIR,
    CSRF_COOKIE_NAME,
    HISTORY_PAGE_SIZE,
    WEB_TEMPLATES_DIR,
)
from Web.services.assessment_service import (
    clear_history,
    is_github_token_configured,
    list_history,
    load_result_json,
    run_assessment,
)
from Web.services.rate_limit_state import (
    get_rate_limit_state,
    update_rate_limit_from_api_usage,
)

logger = logging.getLogger("cve_sentinel.web")

templates = Jinja2Templates(directory=str(WEB_TEMPLATES_DIR))
templates.env.loader = ChoiceLoader(
    [FileSystemLoader(str(WEB_TEMPLATES_DIR)), FileSystemLoader(str(CORE_TEMPLATES_DIR))]
)
templates.env.autoescape = select_autoescape(["html", "xml"], default_for_string=True)

router = APIRouter()


def _base_context(request: Request) -> dict[str, object]:
    rl = get_rate_limit_state()
    return {
        "request": request,
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "token_configured": is_github_token_configured(),
        "rate_limit": rl,
    }


def _render_error(
    request: Request,
    status_code: int,
    title: str,
    message: str,
    hint: str = "",
    reset_utc: str | None = None,
    reset_local: str | None = None,
    reset_epoch: int | None = None,
) -> HTMLResponse:
    ref_id = uuid.uuid4().hex[:6]
    ctx = _base_context(request)
    ctx.update(
        {
            "error_title": title,
            "error_message": message,
            "error_hint": hint,
            "reset_utc": reset_utc,
            "reset_local": reset_local,
            "reset_epoch": reset_epoch,
            "ref_id": ref_id,
        }
    )
    return templates.TemplateResponse(request, "errors.html", ctx, status_code=status_code)


@router.get("/", response_class=HTMLResponse)
def home_form(request: Request) -> Response:
    """Render the assessment input form and issue a CSRF token cookie."""
    csrf_token = request.cookies.get(CSRF_COOKIE_NAME) or secrets.token_urlsafe(32)
    ctx = _base_context(request)
    ctx.update(
        {
            "csrf_token": csrf_token,
            "advisory_url": "",
            "repo_url": "",
            "errors": {},
        }
    )
    response = templates.TemplateResponse(request, "index.html", ctx)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=True,
        samesite="strict",
    )
    return response


@router.post("/assess", response_class=HTMLResponse)
def submit_assessment(
    request: Request,
    advisory_url: str = Form(""),
    repo_url: str = Form(""),
    csrf_token: str = Form(""),
) -> Response:
    """Validate CSRF and inputs, execute pipeline.assess(), and redirect (303) to /assessment/{id}."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    if not cookie_token or not csrf_token or not secrets.compare_digest(cookie_token, csrf_token):
        return _render_error(
            request,
            status_code=403,
            title="Invalid security token",
            message="Your form session could not be verified (CSRF check failed).",
            hint="Please return to the home page, reload the form, and try again.",
        )

    field_errors: dict[str, str] = {}
    try:
        parse_advisory_url(advisory_url)
    except InvalidAdvisoryUrl as exc:
        field_errors["advisory_url"] = str(exc)

    try:
        parse_repo_url(repo_url)
    except InvalidRepoUrl as exc:
        field_errors["repo_url"] = str(exc)

    if field_errors:
        ctx = _base_context(request)
        ctx.update(
            {
                "csrf_token": cookie_token,
                "advisory_url": advisory_url,
                "repo_url": repo_url,
                "errors": field_errors,
            }
        )
        return templates.TemplateResponse(request, "index.html", ctx, status_code=400)

    try:
        result_id, result = run_assessment(advisory_url.strip(), repo_url.strip())
        update_rate_limit_from_api_usage(getattr(result, "api_usage", None))
    except InvalidAdvisoryUrl as exc:
        ctx = _base_context(request)
        ctx.update(
            {
                "csrf_token": cookie_token,
                "advisory_url": advisory_url,
                "repo_url": repo_url,
                "errors": {"advisory_url": str(exc)},
            }
        )
        return templates.TemplateResponse(request, "index.html", ctx, status_code=400)
    except InvalidRepoUrl as exc:
        ctx = _base_context(request)
        ctx.update(
            {
                "csrf_token": cookie_token,
                "advisory_url": advisory_url,
                "repo_url": repo_url,
                "errors": {"repo_url": str(exc)},
            }
        )
        return templates.TemplateResponse(request, "index.html", ctx, status_code=400)
    except RepoNotFound as exc:
        return _render_error(
            request,
            status_code=404,
            title="Repository not found",
            message=str(exc),
            hint="Verify the repository URL and confirm it is public.",
        )
    except RateLimited as exc:
        reset_msg = f" Rate limit resets at {exc.reset_at}." if exc.reset_at else ""
        return _render_error(
            request,
            status_code=429,
            title="API rate limit exceeded",
            message=f"{exc.service} rejected the request due to rate limiting.{reset_msg}",
            hint="Set the GITHUB_TOKEN environment variable or add it to a local .env file (no scopes required) and restart the server for 5,000 requests/hour.",
            reset_utc=exc.reset_at,
            reset_local=getattr(exc, "reset_local", None),
            reset_epoch=getattr(exc, "reset_epoch", None),
        )
    except ServiceUnavailable as exc:
        return _render_error(
            request,
            status_code=502,
            title="Upstream service unavailable",
            message=f"A service did not respond in time: {exc}",
            hint="Try again shortly.",
        )
    except Exception:
        ref_id = uuid.uuid4().hex[:6]
        logger.exception("Unhandled error during web assessment (ref=%s)", ref_id)
        return templates.TemplateResponse(
            request,
            "errors.html",
            {
                **_base_context(request),
                "error_title": "Unexpected error",
                "error_message": "An unexpected internal error occurred while running the assessment.",
                "error_hint": "Check the server logs for details.",
                "ref_id": ref_id,
            },
            status_code=500,
        )

    return RedirectResponse(url=f"/assessment/{result_id}", status_code=303)


@router.get("/assessment/{result_id}", response_class=HTMLResponse)
@router.get("/results/{result_id}", response_class=HTMLResponse)
def view_result(request: Request, result_id: str) -> Response:
    """Display the full 10-section assessment result page by validated UUID4 hex ID."""
    data = load_result_json(result_id)
    if data is None:
        return _render_error(
            request,
            status_code=404,
            title="Assessment not found",
            message="The requested assessment result does not exist or has an invalid ID.",
        )

    canonical = build_canonical_report(data, assessment_id=result_id).to_dict()
    ctx = _base_context(request)
    ctx.update({"result": data, "canonical": canonical, "result_id": result_id})
    return templates.TemplateResponse(request, "results.html", ctx)


@router.get("/history", response_class=HTMLResponse)
def view_history(
    request: Request,
    q: str = Query("", max_length=100),
    outcome: str = Query("", max_length=40),
    sort: str = Query("newest", max_length=20),
    page: int = Query(1, ge=1),
) -> Response:
    """Display searchable, filterable, sortable, paginated assessment history."""
    csrf_token = request.cookies.get(CSRF_COOKIE_NAME) or secrets.token_urlsafe(32)
    items, total_count, total_pages, skipped = list_history(
        query=q,
        outcome_filter=outcome,
        sort=sort,
        page=page,
        page_size=HISTORY_PAGE_SIZE,
    )
    ctx = _base_context(request)
    ctx.update(
        {
            "items": items,
            "total_count": total_count,
            "total_pages": total_pages,
            "current_page": min(page, total_pages),
            "skipped_count": skipped,
            "q": q,
            "outcome_filter": outcome,
            "sort": sort,
            "outcomes": [
                OUTCOME_LIKELY_AFFECTED,
                OUTCOME_POTENTIALLY_AFFECTED,
                OUTCOME_LIKELY_NOT_AFFECTED,
                OUTCOME_UNABLE_TO_DETERMINE,
            ],
            "csrf_token": csrf_token,
        }
    )
    response = templates.TemplateResponse(request, "history.html", ctx)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=True,
        samesite="strict",
    )
    return response


@router.post("/history/clear", response_class=HTMLResponse)
def clear_history_action(
    request: Request,
    csrf_token: str = Form(""),
) -> Response:
    """Clear stored assessment history after CSRF validation."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    if not cookie_token or not csrf_token or not secrets.compare_digest(cookie_token, csrf_token):
        return _render_error(
            request,
            status_code=403,
            title="Invalid security token",
            message="Could not verify request CSRF token while clearing history.",
        )
    clear_history()
    return RedirectResponse(url="/history", status_code=303)


@router.get("/about", response_class=HTMLResponse)
def view_about(request: Request) -> Response:
    """Explain outcomes, confidence levels, scope/limits, combination rules, test matrix, and formats."""
    return templates.TemplateResponse(request, "about.html", _base_context(request))
