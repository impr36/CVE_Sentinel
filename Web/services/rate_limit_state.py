"""Tracks live GitHub REST API rate-limit state across startup and assessments."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import os
from typing import Any

import requests

from CVE_Tool.env_loader import ensure_env_loaded

GITHUB_RATE_LIMIT_URL = "https://api.github.com/rate_limit"


@dataclass
class RateLimitState:
    """Current known GitHub REST API rate-limit status."""

    authenticated: bool = False
    limit: int = 60
    remaining: int | None = None
    reset_epoch: int | None = None
    reset_utc: str | None = None
    reset_local: str | None = None
    verified_from_api: bool = False

    @property
    def low_quota(self) -> bool:
        return self.remaining is not None and self.remaining < 10


_STATE = RateLimitState()


def _format_epoch(epoch: int | None) -> tuple[str | None, str | None]:
    if epoch is None:
        return None, None
    utc_dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    local_dt = utc_dt.astimezone()
    return (
        utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        local_dt.strftime("%Y-%m-%d %H:%M:%S %Z"),
    )


def get_rate_limit_state() -> RateLimitState:
    """Return current rate-limit snapshot (never contains secrets)."""
    ensure_env_loaded()
    token_present = bool(os.environ.get("GITHUB_TOKEN", "").strip())
    if _STATE.authenticated != token_present and not _STATE.verified_from_api:
        _STATE.authenticated = token_present
        _STATE.limit = 5000 if token_present else 60
    return _STATE


def probe_github_rate_limit(timeout: float = 3.0) -> RateLimitState:
    """Call GitHub /rate_limit endpoint at startup to populate real limit & remaining count."""
    ensure_env_loaded()
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CVE-Sentinel/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    _STATE.authenticated = bool(token)
    _STATE.limit = 5000 if token else 60

    try:
        resp = requests.get(GITHUB_RATE_LIMIT_URL, headers=headers, timeout=timeout)
        if resp.status_code == 200:
            data = resp.json()
            core = ((data.get("resources") or {}).get("core")) or data.get("rate") or {}
            lim = core.get("limit")
            rem = core.get("remaining")
            rst = core.get("reset")
            if isinstance(lim, int):
                _STATE.limit = lim
            if isinstance(rem, int):
                _STATE.remaining = rem
            if isinstance(rst, int):
                _STATE.reset_epoch = rst
                _STATE.reset_utc, _STATE.reset_local = _format_epoch(rst)
            _STATE.verified_from_api = True
    except Exception:
        pass

    return _STATE


def update_rate_limit_from_api_usage(api_usage: dict[str, Any] | None) -> None:
    """Update cached rate-limit state from headers observed during an assessment."""
    if not api_usage:
        return
    if "authenticated" in api_usage:
        _STATE.authenticated = bool(api_usage["authenticated"])
    lim = api_usage.get("rate_limit_limit")
    rem = api_usage.get("rate_limit_remaining")
    rst_epoch = api_usage.get("rate_limit_reset_epoch")
    if isinstance(lim, int):
        _STATE.limit = lim
        _STATE.verified_from_api = True
    if isinstance(rem, int):
        _STATE.remaining = rem
        _STATE.verified_from_api = True
    if isinstance(rst_epoch, int):
        _STATE.reset_epoch = rst_epoch
        _STATE.reset_utc, _STATE.reset_local = _format_epoch(rst_epoch)
