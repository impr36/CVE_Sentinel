"""Input URL validation, filename sanitization, package normalization, and safe URL builders."""

from __future__ import annotations

import re
from urllib.parse import quote, urlparse

from CVE_Tool.models import AdvisoryInput, InvalidAdvisoryUrl, InvalidRepoUrl, RepoInput

MAX_URL_LENGTH = 300

_NVD_PATH_RE = re.compile(r"^/vuln/detail/(CVE-\d{4}-\d{4,})/?$", re.IGNORECASE)
_GHSA_PATH_RE = re.compile(
    r"^/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})/?$",
    re.IGNORECASE,
)
_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BRANCH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_./-]+$")
_PEP503_NORMALIZE_RE = re.compile(r"[-_.]+")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def parse_advisory_url(url: str) -> AdvisoryInput:
    """Validate and parse an NVD CVE URL or GitHub Advisory Database URL."""
    if not isinstance(url, str):
        raise InvalidAdvisoryUrl(
            "Advisory URL must be a string. Supported sources: NVD "
            "(https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN) or GitHub Advisory Database "
            "(https://github.com/advisories/GHSA-xxxx-xxxx-xxxx)."
        )

    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LENGTH:
        raise InvalidAdvisoryUrl(
            f"Advisory URL is empty or exceeds {MAX_URL_LENGTH} characters. "
            "Supported sources: NVD or GitHub Advisory Database."
        )

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise InvalidAdvisoryUrl(
            "Advisory URL must use HTTPS. Supported sources: "
            "NVD (https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN) or "
            "GitHub Advisory Database (https://github.com/advisories/GHSA-xxxx-xxxx-xxxx)."
        )

    if parsed.query or parsed.fragment:
        raise InvalidAdvisoryUrl(
            "Advisory URL must not contain query parameters or fragments. "
            "Supported sources: NVD (https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN) or "
            "GitHub Advisory Database (https://github.com/advisories/GHSA-xxxx-xxxx-xxxx)."
        )

    host = parsed.netloc.lower()
    if host == "nvd.nist.gov":
        match = _NVD_PATH_RE.match(parsed.path)
        if not match:
            raise InvalidAdvisoryUrl(
                "Invalid NVD advisory URL. Expected format: "
                "https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN (for example CVE-2018-18074). "
                "Supported sources: NVD and GitHub Advisory Database."
            )
        cve_id = match.group(1).upper()
        return AdvisoryInput(
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            source_type="nvd",
            advisory_id=cve_id,
        )

    if host == "github.com":
        match = _GHSA_PATH_RE.match(parsed.path)
        if not match:
            raise InvalidAdvisoryUrl(
                "Invalid GitHub Advisory URL. Expected format: "
                "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx. "
                "Supported sources: NVD and GitHub Advisory Database."
            )
        raw_ghsa = match.group(1)
        ghsa_id = "GHSA-" + raw_ghsa[5:].lower()
        return AdvisoryInput(
            url=f"https://github.com/advisories/{ghsa_id}",
            source_type="ghsa",
            advisory_id=ghsa_id,
        )

    raise InvalidAdvisoryUrl(
        f"Unsupported advisory host '{host}'. Supported sources: "
        "NVD (https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN) and "
        "GitHub Advisory Database (https://github.com/advisories/GHSA-xxxx-xxxx-xxxx)."
    )


def parse_repo_url(url: str) -> RepoInput:
    """Validate and parse a public GitHub repository URL.

    Tolerates trailing slash, `.git` suffix, and `/tree/<branch>` paths per R1.
    """
    if not isinstance(url, str):
        raise InvalidRepoUrl(
            "Repository URL must be a string. Expected format: https://github.com/<owner>/<repo>."
        )

    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LENGTH:
        raise InvalidRepoUrl(
            f"Repository URL is empty or exceeds {MAX_URL_LENGTH} characters. "
            "Expected format: https://github.com/<owner>/<repo>."
        )

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or parsed.netloc.lower() != "github.com":
        raise InvalidRepoUrl(
            "Only public GitHub repositories are supported. "
            "Expected format: https://github.com/<owner>/<repo>."
        )

    if parsed.query or parsed.fragment:
        raise InvalidRepoUrl(
            "GitHub repository URL must not include query parameters or fragments. "
            "Expected format: https://github.com/<owner>/<repo>."
        )

    parts = [p for p in parsed.path.split("/") if p]
    branch: str | None = None

    if len(parts) == 2:
        owner, repo = parts[0], parts[1]
    elif len(parts) >= 4 and parts[2] == "tree":
        owner, repo = parts[0], parts[1]
        branch_candidate = "/".join(parts[3:])
        if ".." in branch_candidate or not _BRANCH_SEGMENT_RE.match(branch_candidate):
            raise InvalidRepoUrl(
                "Invalid branch name in GitHub repository URL. "
                "Expected format: https://github.com/<owner>/<repo> or .../tree/<branch>."
            )
        branch = branch_candidate
    else:
        raise InvalidRepoUrl(
            "Invalid GitHub repository URL (missing owner or repository name, or unsupported path). "
            "Expected format: https://github.com/<owner>/<repo>."
        )

    if repo.endswith(".git"):
        repo = repo[:-4]

    if (
        not owner
        or not repo
        or owner in {".", ".."}
        or repo in {".", ".."}
        or not _GITHUB_SEGMENT_RE.match(owner)
        or not _GITHUB_SEGMENT_RE.match(repo)
    ):
        raise InvalidRepoUrl(
            "Invalid GitHub owner or repository name. "
            "Expected format: https://github.com/<owner>/<repo>."
        )

    return RepoInput(
        url=f"https://github.com/{owner}/{repo}",
        owner=owner,
        repo=repo,
        branch=branch,
    )


def normalize_package_name(name: str, ecosystem: str | None) -> str:
    """Normalize package names according to ecosystem conventions (PEP 503 for PyPI, lowercase for npm)."""
    stripped = name.strip()
    eco = (ecosystem or "").strip().lower()
    if eco in {"pypi", "pip", "python"}:
        return _PEP503_NORMALIZE_RE.sub("-", stripped).lower()
    return stripped.lower()


def build_github_blob_url(owner: str, repo: str, commit_sha: str, file_path: str) -> str:
    """Construct a safe GitHub blob URL pointing to an exact commit and file path."""
    clean_path = file_path.lstrip("/")
    quoted_path = "/".join(quote(segment, safe="") for segment in clean_path.split("/") if segment)
    quoted_owner = quote(owner, safe="")
    quoted_repo = quote(repo, safe="")
    quoted_sha = quote(commit_sha or "HEAD", safe="")
    return f"https://github.com/{quoted_owner}/{quoted_repo}/blob/{quoted_sha}/{quoted_path}"


def sanitize_https_url(url: str) -> str | None:
    """Return URL if it is a valid HTTPS URL safe for outbound links, else None."""
    if not isinstance(url, str):
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() == "https" and parsed.netloc:
        return cleaned
    return None


def sanitize_filename_part(value: str, fallback: str = "item") -> str:
    """Sanitize any string for download filenames using strict [A-Za-z0-9._-] allowlist."""
    cleaned = _SAFE_FILENAME_RE.sub("-", (value or "").strip()).strip(".-")
    return cleaned or fallback
