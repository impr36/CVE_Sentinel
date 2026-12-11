"""Configuration settings for the CVE Sentinel Web GUI."""

from __future__ import annotations

import os
from pathlib import Path

from CVE_Tool import TOOL_NAME, __version__

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
WEB_TEMPLATES_DIR = BASE_DIR / "templates"
CORE_TEMPLATES_DIR = PROJECT_ROOT / "CVE_Tool" / "templates"
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.environ.get("CVE_SENTINEL_DATA_DIR", str(PROJECT_ROOT / "data")))
REPORTS_DIR = Path(os.environ.get("CVE_SENTINEL_REPORTS_DIR", str(DATA_DIR / "reports")))

APP_NAME = TOOL_NAME
APP_VERSION = __version__

MAX_CONCURRENT_RUNS = 2
MAX_INPUT_LENGTH = 300
MAX_BODY_SIZE_BYTES = 16 * 1024  # 16 KB
HISTORY_PAGE_SIZE = 20

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "testserver"}
CSRF_COOKIE_NAME = "cve_sentinel_csrf"

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
