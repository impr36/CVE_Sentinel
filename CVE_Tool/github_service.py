"""Remote GitHub repository inspection via GitHub REST API and raw.githubusercontent.com.

- Uses REST API ONLY for repo metadata, default-branch commit SHA, and recursive git tree.
- Fetches file contents ONLY from https://raw.githubusercontent.com/... (uncounted).
- Caches responses in-memory and on-disk (data/cache/) with ETag / If-None-Match (304) and 1h TTL.
- Enforces configurable MAX_API_CALLS (25 unauthenticated / 150 with GITHUB_TOKEN) and file/byte budgets.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import os
import time
from typing import Any
from urllib.parse import quote

import requests

from CVE_Tool.cache import DEFAULT_CACHE_TTL_SECONDS, ResponseCache
from CVE_Tool.env_loader import ensure_env_loaded
from CVE_Tool.models import RateLimited, RepoNotFound, ServiceUnavailable

DEFAULT_TIMEOUT = 15
DEFAULT_MAX_API_CALLS_UNAUTH = 25
DEFAULT_MAX_API_CALLS_AUTH = 150
MAX_FILES_FETCHED = 60
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB per fetched file
MAX_TOTAL_BYTES = 10 * 1024 * 1024  # 10 MB total budget per run


@dataclass(frozen=True)
class RepoMetadata:
    """Basic metadata for a public GitHub repository."""

    owner: str
    repo: str
    default_branch: str
    commit_sha: str
    html_url: str


@dataclass(frozen=True)
class RepoTree:
    """Repository file listing at a specific commit SHA."""

    paths: list[str]
    truncated: bool


def _parse_reset_details(
    reset_header: str | None,
    retry_after_header: str | None = None,
) -> tuple[str | None, str | None, int | None, int | None]:
    retry_after: int | None = None
    if retry_after_header and retry_after_header.strip().isdigit():
        retry_after = int(retry_after_header.strip())

    epoch: int | None = None
    if reset_header and reset_header.strip().isdigit():
        epoch = int(reset_header.strip())
    elif retry_after is not None:
        epoch = int(time.time()) + retry_after

    if epoch is not None:
        utc_dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        local_dt = utc_dt.astimezone()
        return (
            utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            local_dt.strftime("%Y-%m-%d %H:%M:%S %Z"),
            epoch,
            retry_after,
        )
    if reset_header and reset_header.strip():
        return reset_header.strip(), reset_header.strip(), None, retry_after
    return None, None, None, retry_after


def default_max_api_calls() -> int:
    """Return configured MAX_API_CALLS (env override, else 150 with token / 25 without)."""
    ensure_env_loaded()
    env_val = os.environ.get("CVE_SENTINEL_MAX_API_CALLS", "").strip()
    if env_val.isdigit() and int(env_val) > 0:
        return int(env_val)
    has_token = bool(os.environ.get("GITHUB_TOKEN", "").strip())
    return DEFAULT_MAX_API_CALLS_AUTH if has_token else DEFAULT_MAX_API_CALLS_UNAUTH


class GitHubService:
    """Read-only remote client for public GitHub repositories with ETag cache, budgets & telemetry."""

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        max_api_calls: int | None = None,
        max_files_fetched: int = MAX_FILES_FETCHED,
        max_file_bytes: int = MAX_FILE_BYTES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
        cache: ResponseCache | None = None,
    ) -> None:
        ensure_env_loaded()
        self.timeout = timeout
        self.max_api_calls = max_api_calls if max_api_calls is not None else default_max_api_calls()
        self.max_files_fetched = max_files_fetched
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes

        self.requests_made: int = 0       # Counted REST API calls against rate limit
        self.raw_files_fetched: int = 0   # raw.githubusercontent.com fetches (uncounted)
        self.files_fetched: int = 0
        self.bytes_fetched: int = 0
        self.cache_hits: int = 0
        self.etag_304_hits: int = 0
        self.budget_exceeded: bool = False
        self.rate_limit_limit: int | None = None
        self.rate_limit_remaining: int | None = None
        self.rate_limit_reset: str | None = None
        self.rate_limit_reset_local: str | None = None
        self.rate_limit_reset_epoch: int | None = None

        if cache is not None:
            self._cache = cache
        else:
            persist = not bool(os.environ.get("PYTEST_CURRENT_TEST"))
            self._cache = ResponseCache(ttl_seconds=DEFAULT_CACHE_TTL_SECONDS, persist_to_disk=persist)

        self._file_cache: dict[tuple[str, str], str] = {}

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CVE-Sentinel/1.0",
        }
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _record_rate_headers(self, headers: Any) -> None:
        if not headers:
            return
        lim = headers.get("X-RateLimit-Limit")
        rem = headers.get("X-RateLimit-Remaining")
        rst = headers.get("X-RateLimit-Reset")
        if isinstance(lim, str) and lim.isdigit():
            self.rate_limit_limit = int(lim)
        if isinstance(rem, str) and rem.isdigit():
            self.rate_limit_remaining = int(rem)
        if isinstance(rst, str) and rst.strip():
            utc_s, local_s, epoch, _ = _parse_reset_details(rst)
            self.rate_limit_reset = utc_s
            self.rate_limit_reset_local = local_s
            self.rate_limit_reset_epoch = epoch

    def get_api_usage(self) -> dict[str, Any]:
        """Return API telemetry and rate-limit state for the current run."""
        return {
            "requests_used": self.requests_made,
            "rest_api_calls": self.requests_made,
            "raw_files_fetched": self.raw_files_fetched,
            "files_fetched": self.files_fetched,
            "bytes_fetched": self.bytes_fetched,
            "max_api_calls": self.max_api_calls,
            "max_files_budget": self.max_files_fetched,
            "max_bytes_budget": self.max_total_bytes,
            "budget_exceeded": self.budget_exceeded,
            "cache_hits": self.cache_hits,
            "etag_304_hits": self.etag_304_hits,
            "rate_limit_limit": self.rate_limit_limit,
            "rate_limit_remaining": self.rate_limit_remaining,
            "rate_limit_reset": self.rate_limit_reset,
            "rate_limit_reset_local": self.rate_limit_reset_local,
            "rate_limit_reset_epoch": self.rate_limit_reset_epoch,
            "authenticated": bool(os.environ.get("GITHUB_TOKEN", "").strip()),
        }

    def _request_json(self, url: str, owner: str, repo: str) -> Any:
        cached = self._cache.get(url)
        if cached is not None and self._cache.is_fresh(cached):
            self.cache_hits += 1
            return cached.payload

        if self.requests_made >= self.max_api_calls:
            self.budget_exceeded = True
            raise RateLimited(
                f"Per-assessment GitHub API call budget ({self.max_api_calls}) reached.",
                service="GitHub",
                reset_at=self.rate_limit_reset,
                reset_local=self.rate_limit_reset_local,
                reset_epoch=self.rate_limit_reset_epoch,
            )

        req_headers = self._headers()
        if cached is not None and cached.etag:
            req_headers["If-None-Match"] = cached.etag

        try:
            resp = requests.get(url, headers=req_headers, timeout=self.timeout)
        except requests.Timeout as exc:
            self.requests_made += 1
            raise ServiceUnavailable("GitHub API request timed out.") from exc
        except requests.RequestException as exc:
            self.requests_made += 1
            raise ServiceUnavailable(f"GitHub API request failed: {exc}") from exc

        self._record_rate_headers(resp.headers)

        # 304 Not Modified does NOT count against GitHub's REST rate limit
        if resp.status_code == 304 and cached is not None:
            self.etag_304_hits += 1
            refreshed = self._cache.refresh_ttl(url, new_etag=resp.headers.get("ETag") or cached.etag)
            if refreshed is not None:
                return refreshed.payload

        self.requests_made += 1
        remaining = resp.headers.get("X-RateLimit-Remaining")
        if resp.status_code in {403, 429} and (remaining == "0" or resp.status_code == 429):
            reset_utc, reset_local, reset_epoch, retry_after = _parse_reset_details(
                resp.headers.get("X-RateLimit-Reset"),
                resp.headers.get("Retry-After"),
            )
            reset_note = f" Rate limit resets at {reset_utc}." if reset_utc else ""
            raise RateLimited(
                f"GitHub API rate limit exceeded.{reset_note} Set GITHUB_TOKEN to raise the limit to 5,000 requests/hour.",
                service="GitHub",
                reset_at=reset_utc,
                reset_local=reset_local,
                reset_epoch=reset_epoch,
                retry_after=retry_after,
            )

        if resp.status_code in {401, 403, 404}:
            raise RepoNotFound(
                f"Repository https://github.com/{owner}/{repo} was not found or is private (public repositories only)."
            )

        if resp.status_code >= 500:
            raise ServiceUnavailable(f"GitHub API returned HTTP {resp.status_code}.")

        if resp.status_code != 200:
            raise ServiceUnavailable(f"GitHub API returned unexpected HTTP {resp.status_code}.")

        try:
            data = resp.json()
        except ValueError as exc:
            raise ServiceUnavailable("GitHub API returned malformed JSON.") from exc

        self._cache.put(url, data, status_code=200, etag=resp.headers.get("ETag"))
        return data

    def get_repo_metadata(self, owner: str, repo: str, branch: str | None = None) -> RepoMetadata:
        """Fetch repository default (or requested) branch and resolve its latest commit SHA."""
        repo_url = f"https://api.github.com/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
        repo_data = self._request_json(repo_url, owner, repo)
        if not isinstance(repo_data, dict):
            raise ServiceUnavailable("GitHub repository metadata payload was invalid.")

        if repo_data.get("private"):
            raise RepoNotFound(
                f"Repository https://github.com/{owner}/{repo} is private (public repositories only)."
            )

        target_branch = branch or str(repo_data.get("default_branch") or "main")
        commit_url = (
            f"https://api.github.com/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
            f"/commits/{quote(target_branch, safe='')}"
        )
        commit_data = self._request_json(commit_url, owner, repo)
        commit_sha = str((commit_data or {}).get("sha") or target_branch)

        return RepoMetadata(
            owner=owner,
            repo=repo,
            default_branch=target_branch,
            commit_sha=commit_sha,
            html_url=f"https://github.com/{owner}/{repo}",
        )

    def get_repo_tree(self, owner: str, repo: str, commit_sha: str) -> RepoTree:
        """Fetch the recursive file tree for a repository at a commit SHA (cached 1h)."""
        tree_url = (
            f"https://api.github.com/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
            f"/git/trees/{quote(commit_sha, safe='')}?recursive=1"
        )
        data = self._request_json(tree_url, owner, repo)
        if not isinstance(data, dict):
            raise ServiceUnavailable("GitHub git tree payload was invalid.")

        entries = data.get("tree") or []
        paths = [
            str(item["path"])
            for item in entries
            if isinstance(item, dict) and item.get("type") == "blob" and isinstance(item.get("path"), str)
        ]
        truncated = bool(data.get("truncated", False))
        return RepoTree(paths=paths, truncated=truncated)

    def fetch_file_content(self, owner: str, repo: str, commit_sha: str, file_path: str) -> str:
        """Fetch raw file text from raw.githubusercontent.com (does not count against REST limit)."""
        cache_key = (commit_sha, file_path)
        if cache_key in self._file_cache:
            self.cache_hits += 1
            return self._file_cache[cache_key]

        quoted_path = "/".join(quote(seg, safe="") for seg in file_path.lstrip("/").split("/") if seg)
        raw_url = (
            f"https://raw.githubusercontent.com/{quote(owner, safe='')}/"
            f"{quote(repo, safe='')}/{quote(commit_sha, safe='')}/{quoted_path}"
        )

        cached = self._cache.get(raw_url)
        if cached is not None and self._cache.is_fresh(cached) and isinstance(cached.payload, str):
            self.cache_hits += 1
            self._file_cache[cache_key] = cached.payload
            return cached.payload

        if self.files_fetched >= self.max_files_fetched:
            self.budget_exceeded = True
            raise ServiceUnavailable(
                f"File fetch budget reached ({self.max_files_fetched} files); skipped {file_path}."
            )
        if self.bytes_fetched >= self.max_total_bytes:
            self.budget_exceeded = True
            raise ServiceUnavailable(
                f"Total byte budget reached ({self.max_total_bytes // (1024 * 1024)} MB); skipped {file_path}."
            )

        req_headers = {"User-Agent": "CVE-Sentinel/1.0"}
        if cached is not None and cached.etag:
            req_headers["If-None-Match"] = cached.etag

        try:
            resp = requests.get(raw_url, headers=req_headers, timeout=self.timeout)
        except requests.Timeout as exc:
            raise ServiceUnavailable(f"Timed out fetching {file_path} from GitHub.") from exc
        except requests.RequestException as exc:
            raise ServiceUnavailable(f"Failed to fetch {file_path} from GitHub: {exc}") from exc

        if resp.status_code == 304 and cached is not None and isinstance(cached.payload, str):
            self.etag_304_hits += 1
            self._cache.refresh_ttl(raw_url, new_etag=resp.headers.get("ETag") or cached.etag)
            self._file_cache[cache_key] = cached.payload
            return cached.payload

        if resp.status_code == 429:
            reset_utc, reset_local, reset_epoch, retry_after = _parse_reset_details(
                resp.headers.get("X-RateLimit-Reset"),
                resp.headers.get("Retry-After"),
            )
            raise RateLimited(
                f"Rate limited while fetching raw file {file_path}.",
                service="GitHub Raw",
                reset_at=reset_utc,
                reset_local=reset_local,
                reset_epoch=reset_epoch,
                retry_after=retry_after,
            )

        if resp.status_code == 404:
            raise ServiceUnavailable(f"File {file_path} not found at commit {commit_sha}.")
        if resp.status_code >= 400:
            raise ServiceUnavailable(f"Failed to fetch {file_path} (HTTP {resp.status_code}).")

        content_len = resp.headers.get("Content-Length")
        if content_len and content_len.isdigit() and int(content_len) > self.max_file_bytes:
            raise ServiceUnavailable(f"File {file_path} exceeds the {self.max_file_bytes // (1024 * 1024)} MB limit.")

        raw_bytes = resp.content if resp.content is not None else resp.text.encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_file_bytes:
            raise ServiceUnavailable(f"File {file_path} exceeds the {self.max_file_bytes // (1024 * 1024)} MB limit.")

        if self.bytes_fetched + len(raw_bytes) > self.max_total_bytes:
            self.budget_exceeded = True
            raise ServiceUnavailable(f"Total byte budget reached while fetching {file_path}.")

        self.raw_files_fetched += 1
        self.files_fetched += 1
        self.bytes_fetched += len(raw_bytes)
        text = raw_bytes.decode("utf-8", errors="replace")
        self._file_cache[cache_key] = text
        self._cache.put(raw_url, text, status_code=200, etag=resp.headers.get("ETag"))
        return text
