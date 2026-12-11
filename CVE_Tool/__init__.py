"""CVE Sentinel core assessment engine package."""

__version__ = "1.0.0"
TOOL_NAME = "CVE Sentinel"

from CVE_Tool.env_loader import ensure_env_loaded

ensure_env_loaded()

from CVE_Tool.models import (
    AssessmentResult,
    CVESentinelError,
    InvalidAdvisoryUrl,
    InvalidRepoUrl,
    ManifestParseError,
    RateLimited,
    RepoNotFound,
    ServiceUnavailable,
)

__all__ = [
    "__version__",
    "TOOL_NAME",
    "AssessmentResult",
    "CVESentinelError",
    "InvalidAdvisoryUrl",
    "InvalidRepoUrl",
    "ManifestParseError",
    "RateLimited",
    "RepoNotFound",
    "ServiceUnavailable",
]
