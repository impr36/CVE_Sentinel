"""Validation helpers and response schemas for the Web interface."""

from __future__ import annotations

from dataclasses import dataclass
import re

from pydantic import BaseModel

RESULT_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def is_valid_result_id(result_id: str) -> bool:
    """Validate that a result identifier is a 32-char lowercase hex UUID4."""
    return bool(isinstance(result_id, str) and RESULT_ID_RE.match(result_id))


class HealthResponse(BaseModel):
    """Schema for /health endpoint."""

    status: str = "ok"


@dataclass(frozen=True)
class HistoryItem:
    """Summary entry displayed on the /history page."""

    result_id: str
    generated_at: str
    advisory_id: str
    repository: str
    outcome: str
    confidence: str
