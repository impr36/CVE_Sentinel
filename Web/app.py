"""FastAPI application entry point with startup rate-limit probe and security middleware."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
import os
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from CVE_Tool.env_loader import ensure_env_loaded
from Web.api import router as api_router
from Web.config import (
    ALLOWED_HOSTS,
    APP_NAME,
    APP_VERSION,
    MAX_BODY_SIZE_BYTES,
    SECURITY_HEADERS,
    STATIC_DIR,
)
from Web.routes import _render_error, router as page_router
from Web.services.rate_limit_state import probe_github_rate_limit

logger = logging.getLogger("cve_sentinel.web")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    ensure_env_loaded()
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        probe_github_rate_limit(timeout=2.5)
    yield


def create_app() -> FastAPI:
    """Construct and configure the CVE Sentinel FastAPI application."""
    app = FastAPI(
        title=APP_NAME,
        version=APP_VERSION,
        docs_url=None,
        redoc_url=None,
        lifespan=_lifespan,
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next) -> Response:
        raw_host = request.headers.get("host", "").split(":")[0].strip().lower()
        if raw_host not in ALLOWED_HOSTS:
            return JSONResponse({"detail": "Invalid Host header."}, status_code=400)

        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > MAX_BODY_SIZE_BYTES:
            return JSONResponse({"detail": "Request body too large."}, status_code=413)

        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
        if request.url.path.endswith((".json", "/health")):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        return _render_error(
            request,
            status_code=exc.status_code,
            title="Not found" if exc.status_code == 404 else f"HTTP {exc.status_code}",
            message=str(exc.detail or "The requested resource could not be loaded."),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
        ref_id = uuid.uuid4().hex[:6]
        logger.exception("Unhandled web exception (ref=%s)", ref_id)
        return _render_error(
            request,
            status_code=500,
            title="Unexpected server error",
            message="An internal error occurred while handling your request.",
            hint=f"Reference: {ref_id}",
        )

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(api_router)
    app.include_router(page_router)
    return app


app = create_app()
