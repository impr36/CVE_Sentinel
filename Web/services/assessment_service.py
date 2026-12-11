"""Thin service bridging Web routes to CVE_Tool.pipeline.assess() and SQLite history."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import threading
import uuid
from typing import Any

from CVE_Tool.models import AssessmentResult
from CVE_Tool.pipeline import assess
from CVE_Tool.reporting import (
    build_canonical_report,
    build_download_filename,
    render_canonical_html,
    render_canonical_json,
)
from Web.config import HISTORY_PAGE_SIZE, MAX_CONCURRENT_RUNS, REPORTS_DIR
from Web.schemas import HistoryItem, is_valid_result_id

_ASSESSMENT_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_RUNS)


def is_github_token_configured() -> bool:
    """Return True if GITHUB_TOKEN is set in the environment (never returns the token)."""
    return bool(os.environ.get("GITHUB_TOKEN", "").strip())


def _db_path(reports_dir: Path | None = None) -> Path:
    target_dir = reports_dir or REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir / "assessments.db"


def _init_db(db_file: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_file), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS assessments (
            id TEXT PRIMARY KEY,
            generated_at TEXT NOT NULL,
            advisory_id TEXT NOT NULL,
            repository TEXT NOT NULL,
            outcome TEXT NOT NULL,
            confidence TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def run_assessment(
    advisory_url: str,
    repo_url: str,
    reports_dir: Path | None = None,
) -> tuple[str, AssessmentResult]:
    """Run pipeline.assess() under a concurrency limit and persist JSON, HTML, and SQLite row."""
    target_dir = reports_dir or REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    result_id = uuid.uuid4().hex

    with _ASSESSMENT_SEMAPHORE:
        result = assess(advisory_url=advisory_url, repo_url=repo_url, out_dir=None)

    raw_dict = result.to_dict()
    canonical = build_canonical_report(result, assessment_id=result_id)

    # Persist canonical downloadable files and internal result snapshot
    json_path = target_dir / f"{result_id}.json"
    html_path = target_dir / f"{result_id}.html"
    json_path.write_text(render_canonical_json(canonical), encoding="utf-8")
    html_path.write_text(render_canonical_html(canonical), encoding="utf-8")

    adv_id = str(
        result.advisory.cve_id
        or result.advisory.ghsa_id
        or result.input.get("advisory_id")
        or "Unknown"
    )
    repo_label = f"{result.repository.get('owner', '?')}/{result.repository.get('repo', '?')}"

    conn = _init_db(_db_path(target_dir))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO assessments
            (id, generated_at, advisory_id, repository, outcome, confidence, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result_id,
                result.generated_at,
                adv_id,
                repo_label,
                result.summary.outcome,
                result.summary.confidence,
                json.dumps(raw_dict, ensure_ascii=False),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return result_id, result


def load_result_json(result_id: str, reports_dir: Path | None = None) -> dict[str, Any] | None:
    """Load a persisted AssessmentResult dict by validated UUID4 hex ID."""
    if not is_valid_result_id(result_id):
        return None
    target_dir = reports_dir or REPORTS_DIR

    db_file = target_dir / "assessments.db"
    if db_file.is_file():
        conn = _init_db(db_file)
        try:
            row = conn.execute(
                "SELECT result_json FROM assessments WHERE id = ?", (result_id,)
            ).fetchone()
            if row is not None:
                data = json.loads(row["result_json"])
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        finally:
            conn.close()

    json_path = target_dir / f"{result_id}.json"
    if not json_path.is_file():
        return None
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def get_download_payload(
    result_id: str,
    ext: str,
    reports_dir: Path | None = None,
) -> tuple[str, str] | None:
    """Return (content, sanitized_download_filename) for JSON or HTML report downloads."""
    if ext not in {"json", "html"} or not is_valid_result_id(result_id):
        return None
    data = load_result_json(result_id, reports_dir=reports_dir)
    if data is None:
        return None

    canonical = build_canonical_report(data, assessment_id=result_id)
    filename = build_download_filename(canonical, ext)
    if ext == "json":
        return render_canonical_json(canonical), filename
    return render_canonical_html(canonical), filename


def list_history(
    reports_dir: Path | None = None,
    query: str = "",
    outcome_filter: str = "",
    sort: str = "newest",
    page: int = 1,
    page_size: int = HISTORY_PAGE_SIZE,
) -> tuple[list[HistoryItem], int, int, int]:
    """Query history with search, outcome filter, sorting, and pagination.

    Returns (items, total_count, total_pages, skipped_count).
    """
    target_dir = reports_dir or REPORTS_DIR
    if not target_dir.is_dir():
        return [], 0, 1, 0

    all_items: list[HistoryItem] = []
    seen_ids: set[str] = set()
    skipped = 0

    db_file = target_dir / "assessments.db"
    if db_file.is_file():
        conn = _init_db(db_file)
        try:
            rows = conn.execute(
                "SELECT id, generated_at, advisory_id, repository, outcome, confidence FROM assessments"
            ).fetchall()
            for r in rows:
                seen_ids.add(r["id"])
                all_items.append(
                    HistoryItem(
                        result_id=r["id"],
                        generated_at=r["generated_at"],
                        advisory_id=r["advisory_id"],
                        repository=r["repository"],
                        outcome=r["outcome"],
                        confidence=r["confidence"],
                    )
                )
        finally:
            conn.close()

    # Also pick up any standalone JSON files not yet in SQLite
    for path in target_dir.iterdir():
        if not (path.is_file() and path.suffix == ".json" and is_valid_result_id(path.stem)):
            continue
        if path.stem in seen_ids:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            summary = data.get("summary") or data.get("assessment") or {}
            advisory = data.get("advisory") or {}
            inp = data.get("input") or {}
            repo = data.get("repository") or {}
            meta = data.get("report_metadata") or {}
            adv_id = advisory.get("cve_id") or advisory.get("ghsa_id") or inp.get("advisory_id") or "Unknown"
            repo_label = f"{repo.get('owner', '?')}/{repo.get('repo', '?')}"
            all_items.append(
                HistoryItem(
                    result_id=path.stem,
                    generated_at=str(data.get("generated_at") or meta.get("generated_at") or ""),
                    advisory_id=str(adv_id),
                    repository=repo_label,
                    outcome=str(summary["outcome"]),
                    confidence=str(summary["confidence"]),
                )
            )
        except Exception:
            skipped += 1

    q = query.strip().lower()
    if q:
        all_items = [
            it
            for it in all_items
            if q in it.advisory_id.lower() or q in it.repository.lower() or q in it.outcome.lower()
        ]

    if outcome_filter:
        all_items = [it for it in all_items if it.outcome == outcome_filter]

    if sort == "oldest":
        all_items.sort(key=lambda it: it.generated_at)
    elif sort == "cve":
        all_items.sort(key=lambda it: (it.advisory_id.lower(), it.generated_at))
    elif sort == "outcome":
        all_items.sort(key=lambda it: (it.outcome.lower(), it.generated_at))
    else:
        all_items.sort(key=lambda it: it.generated_at, reverse=True)

    total_count = len(all_items)
    total_pages = max(1, (total_count + page_size - 1) // page_size)
    safe_page = max(1, min(page, total_pages))
    start = (safe_page - 1) * page_size
    return all_items[start : start + page_size], total_count, total_pages, skipped


def clear_history(reports_dir: Path | None = None) -> int:
    """Delete all stored assessment history rows and report files. Returns count deleted."""
    target_dir = reports_dir or REPORTS_DIR
    if not target_dir.is_dir():
        return 0

    removed = 0
    db_file = target_dir / "assessments.db"
    if db_file.is_file():
        conn = _init_db(db_file)
        try:
            cur = conn.execute("DELETE FROM assessments")
            removed = cur.rowcount or 0
            conn.commit()
        finally:
            conn.close()

    for path in list(target_dir.iterdir()):
        if path.is_file() and path.suffix in {".json", ".html"} and is_valid_result_id(path.stem):
            try:
                path.unlink()
            except OSError:
                pass
    return removed
