"""Environment variable and .env loader using python-dotenv."""

from __future__ import annotations

from pathlib import Path

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:  # pragma: no cover
    load_dotenv = None  # type: ignore[assignment]

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_LOADED = False


def ensure_env_loaded() -> None:
    """Load local .env file once without overriding already-set environment variables."""
    global _LOADED
    if _LOADED:
        return
    env_path = _PROJECT_ROOT / ".env"
    if load_dotenv is not None and env_path.is_file():
        load_dotenv(dotenv_path=env_path, override=False)
    _LOADED = True
