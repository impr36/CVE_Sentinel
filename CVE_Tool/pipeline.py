"""End-to-end assessment orchestration shared by the CLI and Web GUI.

Fetch priority order:
1. Manifests and lockfiles (required for package/version applicability)
2. Configuration files (to evaluate advisory conditions)
3. Bounded sample of source files (for code-use imports/symbols)

If rate limits or API budgets are reached AFTER manifests were read, degrades gracefully
to a partial result rather than failing completely.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from CVE_Tool.advisory_service import AdvisoryService
from CVE_Tool.decision_engine import assess_module, build_assessment_result
from CVE_Tool.dependency_analyzer import analyze_repository_dependencies
from CVE_Tool.evidence_analyzer import inspect_code_use_evidence, inspect_configuration_evidence
from CVE_Tool.github_service import GitHubService
from CVE_Tool.models import (
    SUPPORTED_ECOSYSTEMS,
    AssessmentResult,
    ModuleAssessment,
    RateLimited,
    ServiceUnavailable,
)
from CVE_Tool.report_generator import write_reports
from CVE_Tool.validators import parse_advisory_url, parse_repo_url


def assess(
    advisory_url: str,
    repo_url: str,
    out_dir: str | Path | None = None,
    advisory_service: AdvisoryService | None = None,
    github_service: GitHubService | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> AssessmentResult:
    """Assess whether a public CVE/advisory is relevant to a public GitHub repository."""
    if progress_callback:
        progress_callback("Validating inputs")
    advisory_input = parse_advisory_url(advisory_url)
    repo_input = parse_repo_url(repo_url)

    adv_svc = advisory_service or AdvisoryService()
    gh_svc = github_service or GitHubService()

    if progress_callback:
        progress_callback("Fetching advisory")
    advisory = adv_svc.fetch_advisory(advisory_input)

    if progress_callback:
        progress_callback("Listing repository")
    try:
        meta = gh_svc.get_repo_metadata(repo_input.owner, repo_input.repo, branch=repo_input.branch)  # type: ignore[call-arg]
    except TypeError:
        meta = gh_svc.get_repo_metadata(repo_input.owner, repo_input.repo)
    tree = gh_svc.get_repo_tree(repo_input.owner, repo_input.repo, meta.commit_sha)

    file_cache: dict[str, str] = {}

    def fetch_cached(path: str) -> str:
        if path not in file_cache:
            file_cache[path] = gh_svc.fetch_file_content(
                repo_input.owner, repo_input.repo, meta.commit_sha, path
            )
        return file_cache[path]

    if progress_callback:
        progress_callback("Reading manifests and lockfiles")
    target_eco = advisory.ecosystem if advisory.ecosystem in SUPPORTED_ECOSYSTEMS else None
    repo_deps = analyze_repository_dependencies(
        paths=tree.paths,
        owner=repo_input.owner,
        repo=repo_input.repo,
        commit_sha=meta.commit_sha,
        fetch_file=fetch_cached,
        target_ecosystem=target_eco,
    )

    module_assessments: list[ModuleAssessment] = []
    config_rate_limited = False
    code_rate_limited = False
    rate_limit_detail = ""

    if (
        not advisory.raw_error
        and advisory.ecosystem in SUPPORTED_ECOSYSTEMS
        and advisory.normalized_package_name
        and advisory.mapping_method != "unmapped"
    ):
        if progress_callback:
            progress_callback("Inspecting configuration and code-use evidence")
        has_malformed = bool(repo_deps.malformed_files)
        for mod in repo_deps.modules:
            if mod.ecosystem != advisory.ecosystem:
                continue
            matching_records = [
                r for r in mod.records if r.normalized_name == advisory.normalized_package_name
            ]
            config_ev = []
            code_ev = []
            if matching_records:
                # Priority 2: Configuration files FIRST
                if not config_rate_limited:
                    try:
                        config_ev = inspect_configuration_evidence(
                            advisory=advisory,
                            matching_records=matching_records,
                            repo_paths=tree.paths,
                            owner=repo_input.owner,
                            repo=repo_input.repo,
                            commit_sha=meta.commit_sha,
                            fetch_file=fetch_cached,
                        )
                    except (RateLimited, ServiceUnavailable) as exc:
                        if isinstance(exc, RateLimited) or getattr(gh_svc, "budget_exceeded", False):
                            config_rate_limited = True
                            code_rate_limited = True
                            rate_limit_detail = str(exc)

                # Priority 3: Bounded source files AFTER config
                if not code_rate_limited:
                    try:
                        code_ev = inspect_code_use_evidence(
                            paths=tree.paths,
                            module_path=mod.module_path,
                            ecosystem=mod.ecosystem,
                            package_name=advisory.package_name or matching_records[0].package_name,
                            normalized_name=advisory.normalized_package_name,
                            owner=repo_input.owner,
                            repo=repo_input.repo,
                            commit_sha=meta.commit_sha,
                            fetch_file=fetch_cached,
                            affected_symbols=advisory.affected_symbols,
                        )
                    except (RateLimited, ServiceUnavailable) as exc:
                        if isinstance(exc, RateLimited) or getattr(gh_svc, "budget_exceeded", False):
                            code_rate_limited = True
                            rate_limit_detail = rate_limit_detail or str(exc)

            module_assessments.append(
                assess_module(
                    mod=mod,
                    advisory=advisory,
                    code_evidence=code_ev,
                    config_evidence=config_ev,
                    has_malformed_files=has_malformed,
                    tree_truncated=tree.truncated,
                )
            )

    api_usage: dict[str, Any] = (
        gh_svc.get_api_usage()  # type: ignore[attr-defined]
        if hasattr(gh_svc, "get_api_usage")
        else {"requests_used": 0, "files_fetched": len(file_cache), "bytes_fetched": 0}
    )
    budget_exceeded = bool(getattr(gh_svc, "budget_exceeded", False))

    result = build_assessment_result(
        advisory_input=advisory_input,
        repo_input=repo_input,
        advisory=advisory,
        repo_meta={"default_branch": meta.default_branch, "commit_sha": meta.commit_sha},
        repo_deps=repo_deps,
        module_assessments=module_assessments,
        tree_truncated=tree.truncated,
        api_usage=api_usage,
        budget_exceeded=budget_exceeded,
        config_rate_limited=config_rate_limited,
        code_rate_limited=code_rate_limited,
        rate_limit_detail=rate_limit_detail,
    )

    if out_dir is not None:
        if progress_callback:
            progress_callback("Writing reports")
        write_reports(result, out_dir)

    return result
