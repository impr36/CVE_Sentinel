"""In-memory and on-disk HTTP response cache with ETag and TTL support."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import time
from typing import Any

DEFAULT_CACHE_TTL_SECONDS = 3600  # 1 hour for advisory data and repo trees
DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / "data" / "cache"


@dataclass
class CacheEntry:
    """Cached HTTP response metadata and payload."""

    url: str
    etag: str | None
    stored_at: float
    status_code: int
    payload: Any


class ResponseCache:
    """Two-tier (in-memory + on-disk JSON) cache keyed by request URL."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        persist_to_disk: bool = True,
    ) -> None:
        self.cache_dir = cache_dir if cache_dir is not None else DEFAULT_CACHE_DIR
        self.ttl_seconds = ttl_seconds
        self.persist_to_disk = persist_to_disk
        self._memory: dict[str, CacheEntry] = {}

    def _disk_path(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, url: str) -> CacheEntry | None:
        """Return cached entry from memory or disk regardless of TTL expiration."""
        if url in self._memory:
            return self._memory[url]

        if not self.persist_to_disk:
            return None

        path = self._disk_path(url)
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            entry = CacheEntry(
                url=str(raw["url"]),
                etag=raw.get("etag"),
                stored_at=float(raw["stored_at"]),
                status_code=int(raw["status_code"]),
                payload=raw["payload"],
            )
            self._memory[url] = entry
            return entry
        except Exception:
            return None

    def is_fresh(self, entry: CacheEntry) -> bool:
        """Return True if entry is still within TTL."""
        return (time.time() - entry.stored_at) < self.ttl_seconds

    def put(
        self,
        url: str,
        payload: Any,
        status_code: int = 200,
        etag: str | None = None,
    ) -> CacheEntry:
        """Store entry in memory and on disk."""
        entry = CacheEntry(
            url=url,
            etag=etag,
            stored_at=time.time(),
            status_code=status_code,
            payload=payload,
        )
        self._memory[url] = entry
        if self.persist_to_disk:
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                self._disk_path(url).write_text(
                    json.dumps(
                        {
                            "url": entry.url,
                            "etag": entry.etag,
                            "stored_at": entry.stored_at,
                            "status_code": entry.status_code,
                            "payload": entry.payload,
                        },
                        ensure_ascii=False,
                    ),
                    encoding="utf-8",
                )
            except OSError:
                pass
        return entry

    def refresh_ttl(self, url: str, new_etag: str | None = None) -> CacheEntry | None:
        """Refresh stored_at timestamp on a 304 Not Modified conditional hit."""
        entry = self.get(url)
        if entry is None:
            return None
        return self.put(
            url=url,
            payload=entry.payload,
            status_code=entry.status_code,
            etag=new_etag or entry.etag,
        )
