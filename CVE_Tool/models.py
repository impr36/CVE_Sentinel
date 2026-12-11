"""Shared domain models, constants, and exceptions for CVE Sentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Required assessment outcomes (Problem 2, Section 2)
OUTCOME_LIKELY_AFFECTED = "Likely affected"
OUTCOME_POTENTIALLY_AFFECTED = "Potentially affected"
OUTCOME_LIKELY_NOT_AFFECTED = "Likely not affected"
OUTCOME_UNABLE_TO_DETERMINE = "Unable to determine"

# Aggregation priority for multi-module repositories (most severe wins)
OUTCOME_SEVERITY_ORDER: dict[str, int] = {
    OUTCOME_LIKELY_AFFECTED: 4,
    OUTCOME_POTENTIALLY_AFFECTED: 3,
    OUTCOME_UNABLE_TO_DETERMINE: 2,
    OUTCOME_LIKELY_NOT_AFFECTED: 1,
}

# Confidence levels
CONFIDENCE_HIGH = "High"
CONFIDENCE_MEDIUM = "Medium"
CONFIDENCE_LOW = "Low"

CONFIDENCE_RANK: dict[str, int] = {
    CONFIDENCE_HIGH: 3,
    CONFIDENCE_MEDIUM: 2,
    CONFIDENCE_LOW: 1,
}

SUPPORTED_ECOSYSTEMS = {"PyPI", "npm"}

# R8 comparison result taxonomy
CMP_EXACT_IN_RANGE = "exact-in-range"
CMP_EXACT_OUTSIDE_RANGE = "exact-outside-range"
CMP_CONSTRAINT_OVERLAPS = "constraint-overlaps"
CMP_CONSTRAINT_DISJOINT = "constraint-disjoint"
CMP_FIXED_GUARANTEED = "fixed-guaranteed"
CMP_UNPARSABLE = "unparsable"


class CVESentinelError(Exception):
    """Base exception for CVE Sentinel errors."""


class InvalidAdvisoryUrl(CVESentinelError):
    """Raised when the supplied advisory URL is malformed or unsupported."""


class InvalidRepoUrl(CVESentinelError):
    """Raised when the supplied GitHub repository URL is malformed or unsupported."""


class RepoNotFound(CVESentinelError):
    """Raised when a GitHub repository does not exist or is private."""


class RateLimited(CVESentinelError):
    """Raised when an upstream API rate limit is exceeded."""

    def __init__(
        self,
        message: str,
        service: str = "GitHub",
        reset_at: str | None = None,
        reset_local: str | None = None,
        reset_epoch: int | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.service = service
        self.reset_at = reset_at
        self.reset_local = reset_local
        self.reset_epoch = reset_epoch
        self.retry_after = retry_after


class ServiceUnavailable(CVESentinelError):
    """Raised when an upstream API times out or fails with a service error."""


class ManifestParseError(CVESentinelError):
    """Raised when a manifest or lockfile cannot be parsed."""

    def __init__(self, file_path: str, reason: str) -> None:
        super().__init__(f"{file_path}: {reason}")
        self.file_path = file_path
        self.reason = reason


@dataclass(frozen=True)
class AdvisoryInput:
    """Validated advisory URL metadata."""

    url: str
    source_type: str  # "nvd" or "ghsa"
    advisory_id: str  # "CVE-YYYY-NNNN..." or "GHSA-xxxx-xxxx-xxxx"


@dataclass(frozen=True)
class RepoInput:
    """Validated GitHub repository URL metadata."""

    url: str
    owner: str
    repo: str
    branch: str | None = None


@dataclass
class VersionRange:
    """Structured affected version interval for a package."""

    ecosystem: str
    raw_range: str = ""
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    constraints: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class AdvisoryCondition:
    """Platform, configuration, feature, or environment marker condition."""

    description: str
    kind: str = "configuration"  # platform | configuration | feature | marker
    verifiable: bool = False
    status: str = "unverified"  # unverified | confirmed | contradicted
    evidence: str = ""


@dataclass
class AdvisoryReference:
    """External reference URL with semantic tags (Patch, Advisory, Exploit, etc.)."""

    url: str
    tags: list[str] = field(default_factory=list)


@dataclass
class Advisory:
    """Normalized vulnerability advisory details with field-level provenance."""

    cve_id: str | None = None
    ghsa_id: str | None = None
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    published_date: str | None = None
    package_name: str | None = None
    normalized_package_name: str | None = None
    ecosystem: str | None = None
    affected_ranges: list[VersionRange] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    severity: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cwes: list[str] = field(default_factory=list)
    affected_symbols: list[str] = field(default_factory=list)
    conditions: list[AdvisoryCondition] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    tagged_references: list[AdvisoryReference] = field(default_factory=list)
    source: str = ""
    source_url: str = ""
    mapping_method: str = "unmapped"  # authoritative | heuristic_cpe | unmapped
    provenance: dict[str, str] = field(default_factory=dict)
    raw_error: str | None = None


@dataclass
class DependencyRecord:
    """Single dependency declaration parsed from a repository manifest or lockfile."""

    module_path: str
    ecosystem: str
    package_name: str
    normalized_name: str
    section: str = "dependencies"
    scope: str = "runtime"  # runtime | dev | optional | peer
    declared_constraint: str | None = None
    resolved_version: str | None = None
    version_kind: str = "unknown"  # declared | resolved | unknown
    source_file: str = ""
    source_url: str = ""
    lockfile_file: str | None = None
    lockfile_url: str | None = None
    is_direct: bool = True
    is_unpinned: bool = False
    is_unparseable: bool = False
    unparseable_reason: str | None = None
    environment_marker: str | None = None


@dataclass
class VersionConflict:
    """Conflict or staleness detected across repository dependency files."""

    module_path: str
    package_name: str
    kind: str  # lockfile_vs_manifest | same_priority_disagreement | stale_lockfile
    file_a: str
    url_a: str
    value_a: str
    file_b: str
    url_b: str
    value_b: str
    resolution: str


@dataclass
class CodeUseEvidence:
    """Static import or usage match in a repository source file."""

    file_path: str
    file_url: str
    line_number: int
    snippet: str
    matched_symbol: str
    match_scope: str = "package_only"  # vulnerable_symbol | package_only


@dataclass
class ConfigEvidence:
    """Configuration or platform condition evidence inspected in the repository."""

    condition: str
    status: str  # unverified | confirmed | contradicted
    verifiable: bool = False
    file_path: str | None = None
    file_url: str | None = None
    line_number: int | None = None
    snippet: str = ""
    note: str = ""


@dataclass
class ModuleAssessment:
    """Assessment outcome and evidence for a single repository module."""

    module_path: str
    ecosystem: str
    package_found: bool
    transitive_lockfile_only: bool = False
    transitive_lockfile_version: str | None = None
    transitive_lockfile_file: str | None = None
    transitive_lockfile_url: str | None = None
    package_name_as_written: str | None = None
    section: str | None = None
    scope: str | None = None
    declared_constraint: str | None = None
    resolved_version: str | None = None
    version_kind: str = "unknown"  # declared | resolved | unknown
    version_source_file: str | None = None
    version_source_url: str | None = None
    manifest_file: str | None = None
    manifest_url: str | None = None
    lockfile_file: str | None = None
    lockfile_url: str | None = None
    comparison_code: str = CMP_UNPARSABLE
    version_comparison: str = ""
    outcome: str = OUTCOME_UNABLE_TO_DETERMINE
    confidence: str = CONFIDENCE_LOW
    reason: str = ""
    code_evidence: list[CodeUseEvidence] = field(default_factory=list)
    config_evidence: list[ConfigEvidence] = field(default_factory=list)
    conflicts: list[VersionConflict] = field(default_factory=list)


@dataclass
class ReasoningStep:
    """Single numbered step in the transparent decision trace."""

    step_number: int
    statement: str
    evidence_urls: list[str] = field(default_factory=list)
    status: str = "info"  # pass | warn | fail | info
    rule_id: str = ""


@dataclass
class AssessmentSummary:
    """Top-level assessment summary block."""

    outcome: str
    confidence: str
    principal_reason: str
    key_limitations: list[str] = field(default_factory=list)


@dataclass
class AssessmentDimension:
    """One of the four independent assessment dimensions (R10)."""

    name: str
    status: str
    rationale: str
    evidence: list[Any] = field(default_factory=list)


@dataclass
class AssessmentResult:
    """Complete machine-readable assessment output."""

    tool: str
    version: str
    generated_at: str
    input: dict[str, Any]
    summary: AssessmentSummary
    advisory: Advisory
    repository: dict[str, Any]
    evidence: dict[str, Any]
    dimensions: dict[str, AssessmentDimension] = field(default_factory=dict)
    reasoning_trail: list[ReasoningStep] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    api_usage: dict[str, Any] = field(default_factory=dict)
    test_case_classification: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete assessment result to a JSON-compatible dict."""
        return asdict(self)
