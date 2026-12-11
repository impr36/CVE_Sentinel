"""Decision engine: four assessment dimensions (R10), deterministic outcome/confidence (R11), and trace."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from CVE_Tool import TOOL_NAME, __version__
from CVE_Tool.dependency_analyzer import (
    ModuleDependencies,
    RepositoryDependencies,
    resolve_package_in_module,
)
from CVE_Tool.models import (
    CMP_CONSTRAINT_DISJOINT,
    CMP_CONSTRAINT_OVERLAPS,
    CMP_EXACT_IN_RANGE,
    CMP_EXACT_OUTSIDE_RANGE,
    CMP_FIXED_GUARANTEED,
    CMP_UNPARSABLE,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_RANK,
    OUTCOME_LIKELY_AFFECTED,
    OUTCOME_LIKELY_NOT_AFFECTED,
    OUTCOME_POTENTIALLY_AFFECTED,
    OUTCOME_SEVERITY_ORDER,
    OUTCOME_UNABLE_TO_DETERMINE,
    SUPPORTED_ECOSYSTEMS,
    Advisory,
    AdvisoryInput,
    AssessmentDimension,
    AssessmentResult,
    AssessmentSummary,
    CodeUseEvidence,
    ConfigEvidence,
    ModuleAssessment,
    ReasoningStep,
    RepoInput,
    VersionConflict,
)
from CVE_Tool.version_engine import check_constraint_overlap, is_version_affected

_STANDARD_ASSUMPTIONS = [
    "Direct dependencies are defined as packages declared in supported manifests (requirements*.txt, constraints*.txt, pyproject.toml, Pipfile, setup.py/setup.cfg, package.json).",
    "When both a lockfile and a manifest exist in the same module, the lockfile's exact resolved version takes precedence over the manifest constraint.",
    "Dependencies declared in dev, optional, or peer sections are included as direct dependencies and labeled with their scope.",
    "Advisory conditions are treated as unverified unless confirmed or contradicted by inspected repository configuration files.",
    "The repository is analyzed remotely at a pinned commit SHA without cloning, building, or executing repository code.",
]


def _cap_confidence(current: str, cap: str) -> str:
    if CONFIDENCE_RANK[cap] < CONFIDENCE_RANK[current]:
        return cap
    return current


def _build_global_limitations(
    advisory: Advisory,
    repo_deps: RepositoryDependencies,
    tree_truncated: bool,
    budget_exceeded: bool = False,
) -> list[str]:
    limitations: list[str] = [
        "Transitive dependencies were not exhaustively analysed (out of scope); absence from direct dependencies does not exclude transitive exposure."
    ]
    if tree_truncated:
        limitations.append(
            "GitHub repository file tree response was truncated; some modules or dependency files may not have been discovered."
        )
    if budget_exceeded:
        limitations.append(
            "Per-run remote file or byte fetch budget was reached; inspection of remaining files stopped early."
        )
    if repo_deps.skipped_unsupported_files:
        skipped_list = ", ".join(repo_deps.skipped_unsupported_files[:10])
        limitations.append(
            f"Unsupported lockfiles were found but not parsed: {skipped_list}."
        )
    for bad in repo_deps.malformed_files:
        limitations.append(f"Malformed dependency file skipped: {bad['path']} ({bad['reason']}).")
    for note in repo_deps.notes:
        limitations.append(note)
    if advisory.mapping_method == "heuristic_cpe":
        limitations.append(
            "Package mapping relied heuristically on NVD CPE metadata (GitHub Advisory / OSV data unavailable); confidence is capped at Low."
        )
    if advisory.conditions:
        limitations.append(
            "Advisory contains platform, configuration, or feature conditions; static configuration checks are bounded and may not reflect production runtime."
        )
    limitations.append(
        "Static code-use search inspects a bounded sample of source files by path heuristics; absence of an import match does not prove the package is unused."
    )
    return limitations


def _build_recommendations(
    outcome: str,
    advisory: Advisory,
    module_assessments: list[ModuleAssessment],
) -> list[str]:
    recs: list[str] = []
    fixed_str = ", ".join(advisory.fixed_versions) if advisory.fixed_versions else None

    if outcome == OUTCOME_LIKELY_AFFECTED:
        if fixed_str and advisory.package_name:
            recs.append(f"Upgrade {advisory.package_name} to a fixed version ({fixed_str}) and regenerate lockfiles.")
        else:
            recs.append("Upgrade or patch the affected dependency to a non-vulnerable release.")
    elif outcome == OUTCOME_POTENTIALLY_AFFECTED:
        if fixed_str and advisory.package_name:
            recs.append(f"Pin {advisory.package_name} to >= {fixed_str} (outside affected ranges) and commit a lockfile.")
        else:
            recs.append("Pin an exact resolved version in a lockfile to eliminate range ambiguity.")

    if any(m.transitive_lockfile_only for m in module_assessments):
        recs.append("Package appears transitively in a lockfile; review parent dependencies and upgrade the transitive chain.")

    if any(c.status == "unverified" for m in module_assessments for c in m.config_evidence):
        recs.append("Manually verify unverified advisory platform/configuration conditions against your deployment environment.")

    if outcome == OUTCOME_LIKELY_NOT_AFFECTED:
        recs.append("Check transitive dependencies with a full SCA scanner before closing risk if indirect exposure is possible.")
    else:
        recs.append("Validate findings in CI with a full Software Composition Analysis (SCA) tool prior to release.")

    return recs


def _classify_test_scenario(
    advisory: Advisory,
    repo_deps: RepositoryDependencies,
    module_assessments: list[ModuleAssessment],
    tree_truncated: bool,
    overall_outcome: str,
) -> dict[str, str]:
    if advisory.raw_error:
        return {"scenario": "advisory_unavailable", "rule": "Rule-1: Advisory missing/unparsable -> Unable to determine (Low)"}
    if not advisory.ecosystem or advisory.ecosystem not in SUPPORTED_ECOSYSTEMS:
        return {"scenario": "unsupported_ecosystem", "rule": "Rule-1: Unsupported ecosystem -> Unable to determine (Low)"}
    if not advisory.normalized_package_name or advisory.mapping_method == "unmapped":
        return {"scenario": "unmapped_package", "rule": "Rule-1: Product unmapped -> Unable to determine (Low)"}
    if not module_assessments and repo_deps.malformed_files:
        return {"scenario": "malformed_manifests", "rule": "Rule-9: No readable manifests -> Unable to determine (Low)"}
    if tree_truncated:
        return {"scenario": "truncated_tree", "rule": "Cap-Low: Truncated GitHub tree lowers confidence to Low"}
    if len(module_assessments) > 1 and len({m.outcome for m in module_assessments}) > 1:
        return {"scenario": "monorepo_mixed_modules", "rule": "Aggregation: Most severe module outcome wins"}
    if any(m.conflicts for m in module_assessments):
        return {"scenario": "manifest_lockfile_conflict", "rule": "Conflict: Lockfile preferred over manifest; confidence capped at Medium"}
    if any(m.transitive_lockfile_only for m in module_assessments):
        return {"scenario": "transitive_lockfile_only", "rule": "Rule-2 + R6: Absent from direct deps (transitive lockfile hit noted)"}

    for m in module_assessments:
        if m.package_found:
            if m.comparison_code == CMP_EXACT_IN_RANGE:
                return {"scenario": "exact_version_in_range", "rule": "Rule-3: Exact version inside affected range -> Likely affected"}
            if m.comparison_code in {CMP_EXACT_OUTSIDE_RANGE, CMP_FIXED_GUARANTEED} and m.resolved_version:
                return {"scenario": "exact_version_outside_range", "rule": "Rule-4: Exact version outside affected range -> Likely not affected"}
            if m.comparison_code == CMP_CONSTRAINT_OVERLAPS:
                return {"scenario": "constraint_overlaps", "rule": "Rule-5: Constraint overlaps affected range -> Potentially affected (Medium)"}
            if m.comparison_code in {CMP_CONSTRAINT_DISJOINT, CMP_FIXED_GUARANTEED}:
                return {"scenario": "constraint_disjoint", "rule": "Rule-6: Constraint excludes all affected versions -> Likely not affected (Medium)"}
            if m.comparison_code == CMP_UNPARSABLE and not m.declared_constraint:
                return {"scenario": "unpinned_no_lockfile", "rule": "Rule-7: Unpinned package -> Potentially affected (Low)"}
            if m.comparison_code == CMP_UNPARSABLE:
                return {"scenario": "unparsable_or_missing_range", "rule": "Rule-8: Unparsable version/missing range -> Unable to determine (Low)"}

    if overall_outcome == OUTCOME_LIKELY_NOT_AFFECTED:
        return {"scenario": "package_absent", "rule": "Rule-2: Direct package absent -> Likely not affected (High)"}
    return {"scenario": "general_assessment", "rule": "Deterministic rule table evaluation"}


def assess_module(
    mod: ModuleDependencies,
    advisory: Advisory,
    code_evidence: list[CodeUseEvidence],
    config_evidence: list[ConfigEvidence],
    has_malformed_files: bool,
    tree_truncated: bool,
) -> ModuleAssessment:
    """Assess a single repository module against the normalized advisory."""
    assert advisory.normalized_package_name is not None
    (
        matches,
        declared_constraint,
        resolved_version,
        version_source_file,
        version_source_url,
        conflicts,
        trans_hit,
    ) = resolve_package_in_module(mod, advisory.normalized_package_name)

    primary_manifest = mod.manifests[0] if mod.manifests else None
    primary_manifest_url = mod.manifest_urls.get(primary_manifest) if primary_manifest else None
    primary_lock = mod.lockfiles[0] if mod.lockfiles else None
    primary_lock_url = mod.lockfile_urls.get(primary_lock) if primary_lock else None

    if not matches:
        conf = CONFIDENCE_HIGH
        if has_malformed_files:
            conf = _cap_confidence(conf, CONFIDENCE_MEDIUM)
        if tree_truncated or advisory.mapping_method == "heuristic_cpe":
            conf = _cap_confidence(conf, CONFIDENCE_LOW)

        trans_only = trans_hit is not None
        trans_ver = trans_hit[1] if trans_hit else None
        trans_file = trans_hit[2] if trans_hit else None
        trans_url = trans_hit[3] if trans_hit else None

        reason = f"{advisory.package_name} is not declared as a direct dependency in module '{mod.module_path}'."
        if trans_only:
            reason += f" Informational: transitive (lockfile only) entry {trans_ver} found in {trans_file}."

        return ModuleAssessment(
            module_path=mod.module_path,
            ecosystem=mod.ecosystem,
            package_found=False,
            transitive_lockfile_only=trans_only,
            transitive_lockfile_version=trans_ver,
            transitive_lockfile_file=trans_file,
            transitive_lockfile_url=trans_url,
            manifest_file=primary_manifest,
            manifest_url=primary_manifest_url,
            lockfile_file=primary_lock,
            lockfile_url=primary_lock_url,
            comparison_code=CMP_EXACT_OUTSIDE_RANGE if not trans_only else CMP_UNPARSABLE,
            version_comparison="Not declared directly in manifest." + (
                f" Found as transitive (lockfile only) {trans_ver} in {trans_file}." if trans_only else ""
            ),
            outcome=OUTCOME_LIKELY_NOT_AFFECTED,
            confidence=conf,
            reason=reason,
        )

    primary = matches[0]
    conflict_kinds = {c.kind for c in conflicts}
    has_unverified_condition = any(c.status == "unverified" for c in config_evidence)
    all_conditions_contradicted = bool(config_evidence) and all(c.status == "contradicted" for c in config_evidence)

    if "same_priority_disagreement" in conflict_kinds and resolved_version is None:
        return ModuleAssessment(
            module_path=mod.module_path,
            ecosystem=mod.ecosystem,
            package_found=True,
            package_name_as_written=primary.package_name,
            section=primary.section,
            scope=primary.scope,
            declared_constraint=declared_constraint,
            resolved_version=None,
            version_kind="declared" if declared_constraint else "unknown",
            version_source_file=version_source_file,
            version_source_url=version_source_url,
            manifest_file=primary.source_file,
            manifest_url=primary.source_url,
            lockfile_file=primary_lock,
            lockfile_url=primary_lock_url,
            comparison_code=CMP_UNPARSABLE,
            version_comparison="Conflicting declarations in same-priority manifests.",
            outcome=OUTCOME_POTENTIALLY_AFFECTED,
            confidence=CONFIDENCE_LOW,
            reason=f"Conflicting declarations for {primary.package_name} across same-priority manifests in module '{mod.module_path}'.",
            code_evidence=code_evidence,
            config_evidence=config_evidence,
            conflicts=conflicts,
        )
    
    is_npm_latest = (
        mod.ecosystem.lower() in {"npm", "node", "nodejs"}
        and (declared_constraint or "").strip().lower() == "latest"
        )
    if primary.is_unparseable and not resolved_version and not is_npm_latest:
        return ModuleAssessment(
            module_path=mod.module_path,
            ecosystem=mod.ecosystem,
            package_found=True,
            package_name_as_written=primary.package_name,
            section=primary.section,
            scope=primary.scope,
            declared_constraint=declared_constraint,
            resolved_version=None,
            version_kind="unknown",
            version_source_file=primary.source_file,
            version_source_url=primary.source_url,
            manifest_file=primary.source_file,
            manifest_url=primary.source_url,
            lockfile_file=primary_lock,
            lockfile_url=primary_lock_url,
            comparison_code=CMP_UNPARSABLE,
            version_comparison="Version could not be parsed.",
            outcome=OUTCOME_UNABLE_TO_DETERMINE,
            confidence=CONFIDENCE_LOW,
            reason=(
                f"Requirement '{primary.package_name}' in {primary.source_file} "
                f"{primary.unparseable_reason or 'cannot be mapped to a registry version'}."
            ),
            code_evidence=code_evidence,
            config_evidence=config_evidence,
            conflicts=conflicts,
        )

    if resolved_version is not None:
        vcheck = is_version_affected(
            resolved_version,
            advisory.affected_ranges,
            mod.ecosystem,
            fixed_versions=advisory.fixed_versions,
        )
        if vcheck.is_affected is None:
            return ModuleAssessment(
                module_path=mod.module_path,
                ecosystem=mod.ecosystem,
                package_found=True,
                package_name_as_written=primary.package_name,
                section=primary.section,
                scope=primary.scope,
                declared_constraint=declared_constraint,
                resolved_version=resolved_version,
                version_kind="resolved",
                version_source_file=version_source_file,
                version_source_url=version_source_url,
                manifest_file=primary.source_file,
                manifest_url=primary.source_url,
                lockfile_file=primary_lock,
                lockfile_url=primary_lock_url,
                comparison_code=vcheck.comparison_code,
                version_comparison=vcheck.explanation,
                outcome=OUTCOME_UNABLE_TO_DETERMINE,
                confidence=CONFIDENCE_LOW,
                reason=vcheck.explanation,
                code_evidence=code_evidence,
                config_evidence=config_evidence,
                conflicts=conflicts,
            )

        outcome = OUTCOME_LIKELY_AFFECTED if vcheck.is_affected else OUTCOME_LIKELY_NOT_AFFECTED
        conf = CONFIDENCE_HIGH
        if has_unverified_condition or "lockfile_vs_manifest" in conflict_kinds or has_malformed_files:
            conf = _cap_confidence(conf, CONFIDENCE_MEDIUM)
        if (
            "stale_lockfile" in conflict_kinds
            or "same_priority_disagreement" in conflict_kinds
            or advisory.mapping_method == "heuristic_cpe"
            or tree_truncated
        ):
            conf = _cap_confidence(conf, CONFIDENCE_LOW)

        source_label = version_source_file or primary.source_file
        reason = (
            f"{primary.package_name} {resolved_version} ({source_label}) is "
            f"{'within' if vcheck.is_affected else 'outside'} the affected range ({vcheck.explanation})."
        )
        if vcheck.is_affected and all_conditions_contradicted:
            reason += " Note: repository configuration appears to contradict the advisory's applicability condition."

        return ModuleAssessment(
            module_path=mod.module_path,
            ecosystem=mod.ecosystem,
            package_found=True,
            package_name_as_written=primary.package_name,
            section=primary.section,
            scope=primary.scope,
            declared_constraint=declared_constraint,
            resolved_version=resolved_version,
            version_kind="resolved",
            version_source_file=version_source_file,
            version_source_url=version_source_url,
            manifest_file=primary.source_file,
            manifest_url=primary.source_url,
            lockfile_file=primary_lock,
            lockfile_url=primary_lock_url,
            comparison_code=vcheck.comparison_code,
            version_comparison=vcheck.explanation,
            outcome=outcome,
            confidence=conf,
            reason=reason,
            code_evidence=code_evidence,
            config_evidence=config_evidence,
            conflicts=conflicts,
        )

    if declared_constraint and not is_npm_latest:
        ccheck = check_constraint_overlap(
            declared_constraint,
            advisory.affected_ranges,
            mod.ecosystem,
            fixed_versions=advisory.fixed_versions,
        )
        if ccheck.status == "overlaps":
            outcome = OUTCOME_POTENTIALLY_AFFECTED
            conf = CONFIDENCE_MEDIUM
        elif ccheck.status == "excludes_all":
            outcome = OUTCOME_LIKELY_NOT_AFFECTED
            conf = CONFIDENCE_MEDIUM
        else:
            outcome = OUTCOME_UNABLE_TO_DETERMINE
            conf = CONFIDENCE_LOW

        if advisory.mapping_method == "heuristic_cpe" or tree_truncated:
            conf = _cap_confidence(conf, CONFIDENCE_LOW)

        return ModuleAssessment(
            module_path=mod.module_path,
            ecosystem=mod.ecosystem,
            package_found=True,
            package_name_as_written=primary.package_name,
            section=primary.section,
            scope=primary.scope,
            declared_constraint=declared_constraint,
            resolved_version=None,
            version_kind="declared",
            version_source_file=primary.source_file,
            version_source_url=primary.source_url,
            manifest_file=primary.source_file,
            manifest_url=primary.source_url,
            lockfile_file=primary_lock,
            lockfile_url=primary_lock_url,
            comparison_code=ccheck.comparison_code,
            version_comparison=ccheck.explanation,
            outcome=outcome,
            confidence=conf,
            reason=ccheck.explanation,
            code_evidence=code_evidence,
            config_evidence=config_evidence,
            conflicts=conflicts,
        )

    return ModuleAssessment(
        module_path=mod.module_path,
        ecosystem=mod.ecosystem,
        package_found=True,
        package_name_as_written=primary.package_name,
        section=primary.section,
        scope=primary.scope,
        declared_constraint=None,
        resolved_version=None,
        version_kind="unknown",
        version_source_file=primary.source_file,
        version_source_url=primary.source_url,
        manifest_file=primary.source_file,
        manifest_url=primary.source_url,
        lockfile_file=primary_lock,
        lockfile_url=primary_lock_url,
        comparison_code=CMP_UNPARSABLE,
        version_comparison="No version constraint or resolved version available.",
        outcome=OUTCOME_POTENTIALLY_AFFECTED,
        confidence=CONFIDENCE_LOW,
        reason=(
            f"{primary.package_name} is declared in {primary.source_file} with no version information "
            "and no lockfile is available."
        ),
        code_evidence=code_evidence,
        config_evidence=config_evidence,
        conflicts=conflicts,
    )


def _build_four_dimensions(
    module_assessments: list[ModuleAssessment],
    all_version_ev: list[dict[str, Any]],
    all_code_ev: list[CodeUseEvidence],
    all_config_ev: list[ConfigEvidence],
    overall_outcome: str,
    overall_confidence: str,
    principal_reason: str,
    config_rate_limited: bool = False,
    code_rate_limited: bool = False,
) -> dict[str, AssessmentDimension]:
    found_mods = [m for m in module_assessments if m.package_found]
    trans_mods = [m for m in module_assessments if m.transitive_lockfile_only]

    if not module_assessments:
        pkg_status = "Indeterminate" if overall_outcome == OUTCOME_UNABLE_TO_DETERMINE else "Not applicable"
        pkg_rationale = principal_reason
    elif found_mods:
        pkg_status = "Applicable" if any(m.outcome in {OUTCOME_LIKELY_AFFECTED, OUTCOME_POTENTIALLY_AFFECTED} for m in found_mods) else "Outside affected range"
        pkg_rationale = "; ".join(m.reason for m in found_mods[:3])
    elif trans_mods:
        pkg_status = "Transitive (lockfile only)"
        pkg_rationale = "; ".join(m.reason for m in trans_mods[:2])
    else:
        pkg_status = "Not declared directly"
        pkg_rationale = "Target package is absent from direct dependencies across scanned manifests."

    vuln_sym_hits = [c for c in all_code_ev if c.match_scope == "vulnerable_symbol"]
    if code_rate_limited:
        code_status = "not inspected (rate limit)"
        code_rationale = "Source-file code-use inspection was halted because the GitHub rate limit or API budget was reached after manifests were read."
    elif vuln_sym_hits:
        code_status = "Vulnerable symbol matched"
        code_rationale = f"Found {len(vuln_sym_hits)} reference(s) to advisory-mentioned symbol(s) alongside {len(all_code_ev)} total match(es) in sampled source files."
    elif all_code_ev:
        code_status = "Package import matched"
        code_rationale = f"Found {len(all_code_ev)} package import/require match(es) in sampled source files (non-exhaustive static search)."
    else:
        code_status = "No import matched"
        code_rationale = "No matching import or symbol found in the bounded source sample; absence of code evidence never rules out impact."

    if config_rate_limited:
        cfg_status = "not inspected (rate limit)"
        cfg_rationale = "Configuration inspection was halted because the GitHub rate limit or API budget was reached after manifests were read."
    elif not all_config_ev:
        cfg_status = "No conditions stated"
        cfg_rationale = "Advisory states no explicit platform, feature, or configuration preconditions."
    elif any(c.status == "confirmed" for c in all_config_ev):
        cfg_status = "Condition confirmed"
        cfg_rationale = "Inspected repository configuration matched an advisory applicability condition."
    elif all(c.status == "contradicted" for c in all_config_ev):
        cfg_status = "Condition contradicted"
        cfg_rationale = "Inspected repository configuration appears to contradict the advisory condition (confidence capped conservatively)."
    else:
        cfg_status = "Conditions unverified"
        cfg_rationale = f"{len(all_config_ev)} condition(s) could not be conclusively verified from static configuration files."

    return {
        "package_version": AssessmentDimension(
            name="Package / Version Applicability",
            status=pkg_status,
            rationale=pkg_rationale,
            evidence=all_version_ev,
        ),
        "code_use": AssessmentDimension(
            name="Code-Use Evidence",
            status=code_status,
            rationale=code_rationale,
            evidence=all_code_ev,
        ),
        "configuration": AssessmentDimension(
            name="Configuration Evidence",
            status=cfg_status,
            rationale=cfg_rationale,
            evidence=all_config_ev,
        ),
        "overall": AssessmentDimension(
            name="Overall Assessment",
            status=f"{overall_outcome} ({overall_confidence})",
            rationale=principal_reason,
            evidence=[{"outcome": overall_outcome, "confidence": overall_confidence}],
        ),
    }


def build_assessment_result(
    advisory_input: AdvisoryInput,
    repo_input: RepoInput,
    advisory: Advisory,
    repo_meta: dict[str, Any],
    repo_deps: RepositoryDependencies,
    module_assessments: list[ModuleAssessment],
    tree_truncated: bool = False,
    api_usage: dict[str, Any] | None = None,
    budget_exceeded: bool = False,
    config_rate_limited: bool = False,
    code_rate_limited: bool = False,
    rate_limit_detail: str = "",
) -> AssessmentResult:
    """Combine advisory, dependency, code, and config evidence into a final AssessmentResult."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []
    warnings: list[str] = []
    trail: list[ReasoningStep] = []

    def add_step(statement: str, urls: list[str] | None = None, status: str = "info", rule_id: str = "") -> None:
        trail.append(
            ReasoningStep(
                step_number=len(trail) + 1,
                statement=statement,
                evidence_urls=[u for u in (urls or []) if u],
                status=status,
                rule_id=rule_id,
            )
        )

    if tree_truncated:
        warnings.append("GitHub recursive tree listing was truncated; some files may be missing.")
    if budget_exceeded:
        warnings.append("Remote file/byte budget was reached before all secondary files were inspected.")
    if config_rate_limited or code_rate_limited:
        detail_suffix = f" ({rate_limit_detail})" if rate_limit_detail else ""
        warnings.append(
            f"Partial result: rate limit or API budget was reached after reading manifests{detail_suffix}; "
            "code-use and/or configuration inspection was skipped and confidence was lowered."
        )
    for bad in repo_deps.malformed_files:
        warnings.append(f"Malformed dependency file skipped: {bad['path']} ({bad['reason']}).")
    for skipped in repo_deps.skipped_unsupported_files:
        warnings.append(f"Unsupported dependency file skipped: {skipped}.")
    for m in module_assessments:
        if m.transitive_lockfile_only:
            warnings.append(
                f"Informational: {advisory.package_name} {m.transitive_lockfile_version} found as transitive (lockfile only) in {m.transitive_lockfile_file}."
            )

    base_repo_block = {
        "owner": repo_input.owner,
        "repo": repo_input.repo,
        "url": repo_input.url,
        "default_branch": repo_meta.get("default_branch", ""),
        "commit_sha": repo_meta.get("commit_sha", ""),
        "tree_truncated": tree_truncated,
        "modules_scanned": len(repo_deps.modules),
        "supported_files_found": repo_deps.supported_files_found,
        "skipped_unsupported_files": repo_deps.skipped_unsupported_files,
        "malformed_files": repo_deps.malformed_files,
    }

    input_block = {
        "advisory_url": advisory_input.url,
        "repo_url": repo_input.url,
        "advisory_id": advisory_input.advisory_id,
        "advisory_source": advisory_input.source_type,
        "owner": repo_input.owner,
        "repo": repo_input.repo,
    }

    # Case 1: Advisory could not be retrieved or parsed
    if advisory.raw_error:
        errors.append(advisory.raw_error)
        add_step(
            f"Advisory retrieval/parsing failed for {advisory_input.advisory_id}: {advisory.raw_error}",
            [advisory_input.url],
            status="fail",
            rule_id="R2-ERROR",
        )
        limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
        dims = _build_four_dimensions([], [], [], [], OUTCOME_UNABLE_TO_DETERMINE, CONFIDENCE_LOW, advisory.raw_error)
        return AssessmentResult(
            tool=TOOL_NAME,
            version=__version__,
            generated_at=now_iso,
            input=input_block,
            summary=AssessmentSummary(
                outcome=OUTCOME_UNABLE_TO_DETERMINE,
                confidence=CONFIDENCE_LOW,
                principal_reason=advisory.raw_error,
                key_limitations=limitations[:3],
            ),
            advisory=advisory,
            repository=base_repo_block,
            evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
            dimensions=dims,
            reasoning_trail=trail,
            assumptions=list(_STANDARD_ASSUMPTIONS),
            limitations=limitations,
            recommendations=_build_recommendations(OUTCOME_UNABLE_TO_DETERMINE, advisory, []),
            warnings=warnings,
            api_usage=api_usage or {},
            test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_UNABLE_TO_DETERMINE),
            errors=errors,
        )

    adv_label = advisory.cve_id or advisory.ghsa_id or advisory_input.advisory_id
    add_step(
        f"Advisory {adv_label} retrieved from {advisory.source} (mapping: {advisory.mapping_method}).",
        [advisory.source_url],
        status="pass",
        rule_id="R2-FETCH",
    )

    # Case 2: No package data at all in advisory (TC_CVE_014)
    if not advisory.package_name and not advisory.ecosystem:
        reason = f"Affected package data is not available in advisory {adv_label}."
        add_step(reason, status="warn", rule_id="R3-NO-PKG")
        limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
        dims = _build_four_dimensions([], [], [], [], OUTCOME_UNABLE_TO_DETERMINE, CONFIDENCE_LOW, reason)
        return AssessmentResult(
            tool=TOOL_NAME,
            version=__version__,
            generated_at=now_iso,
            input=input_block,
            summary=AssessmentSummary(
                outcome=OUTCOME_UNABLE_TO_DETERMINE,
                confidence=CONFIDENCE_LOW,
                principal_reason=reason,
                key_limitations=limitations[:3],
            ),
            advisory=advisory,
            repository=base_repo_block,
            evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
            dimensions=dims,
            reasoning_trail=trail,
            assumptions=list(_STANDARD_ASSUMPTIONS),
            limitations=limitations,
            recommendations=_build_recommendations(OUTCOME_UNABLE_TO_DETERMINE, advisory, []),
            warnings=warnings,
            api_usage=api_usage or {},
            test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_UNABLE_TO_DETERMINE),
            errors=errors,
        )

    # Case 3: Unsupported ecosystem
    if not advisory.ecosystem or advisory.ecosystem not in SUPPORTED_ECOSYSTEMS:
        eco_name = advisory.ecosystem or "unknown"
        reason = f"Ecosystem '{eco_name}' is not supported (PyPI and npm only)."
        add_step(reason, status="warn", rule_id="R3-UNSUPPORTED-ECO")
        limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
        dims = _build_four_dimensions([], [], [], [], OUTCOME_UNABLE_TO_DETERMINE, CONFIDENCE_LOW, reason)
        return AssessmentResult(
            tool=TOOL_NAME,
            version=__version__,
            generated_at=now_iso,
            input=input_block,
            summary=AssessmentSummary(
                outcome=OUTCOME_UNABLE_TO_DETERMINE,
                confidence=CONFIDENCE_LOW,
                principal_reason=reason,
                key_limitations=limitations[:3],
            ),
            advisory=advisory,
            repository=base_repo_block,
            evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
            dimensions=dims,
            reasoning_trail=trail,
            assumptions=list(_STANDARD_ASSUMPTIONS),
            limitations=limitations,
            recommendations=_build_recommendations(OUTCOME_UNABLE_TO_DETERMINE, advisory, []),
            warnings=warnings,
            api_usage=api_usage or {},
            test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_UNABLE_TO_DETERMINE),
            errors=errors,
        )

    # Case 3: Package could not be mapped
    if not advisory.package_name or not advisory.normalized_package_name or advisory.mapping_method == "unmapped":
        reason = f"Affected product in {adv_label} could not be mapped to a {advisory.ecosystem} package."
        add_step(reason, status="warn", rule_id="R3-UNMAPPED")
        limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
        dims = _build_four_dimensions([], [], [], [], OUTCOME_UNABLE_TO_DETERMINE, CONFIDENCE_LOW, reason)
        return AssessmentResult(
            tool=TOOL_NAME,
            version=__version__,
            generated_at=now_iso,
            input=input_block,
            summary=AssessmentSummary(
                outcome=OUTCOME_UNABLE_TO_DETERMINE,
                confidence=CONFIDENCE_LOW,
                principal_reason=reason,
                key_limitations=limitations[:3],
            ),
            advisory=advisory,
            repository=base_repo_block,
            evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
            dimensions=dims,
            reasoning_trail=trail,
            assumptions=list(_STANDARD_ASSUMPTIONS),
            limitations=limitations,
            recommendations=_build_recommendations(OUTCOME_UNABLE_TO_DETERMINE, advisory, []),
            warnings=warnings,
            api_usage=api_usage or {},
            test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_UNABLE_TO_DETERMINE),
            errors=errors,
        )

    range_summary = ", ".join(r.raw_range for r in advisory.affected_ranges if r.raw_range) or "unspecified"
    fixed_summary = ", ".join(advisory.fixed_versions) if advisory.fixed_versions else "none listed"
    add_step(
        f"Target package: {advisory.ecosystem}/{advisory.package_name}. Affected range: {range_summary}. Fixed: {fixed_summary}.",
        status="info",
        rule_id="R3-RANGE",
    )

    if not module_assessments:
        malformed_paths = {m["path"] for m in repo_deps.malformed_files}
        valid_files = [p for p in repo_deps.supported_files_found if p not in malformed_paths]

        if not valid_files or repo_deps.malformed_files:
            if repo_deps.malformed_files:
                reason = "Discovered dependency files were malformed and could not be parsed."
            else:
                reason = "No supported Python or Node.js manifest files were found in the repository."
            add_step(reason, status="warn", rule_id="R5-NO-MANIFESTS")
            limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
            dims = _build_four_dimensions([], [], [], [], OUTCOME_UNABLE_TO_DETERMINE, CONFIDENCE_LOW, reason)
            return AssessmentResult(
                tool=TOOL_NAME,
                version=__version__,
                generated_at=now_iso,
                input=input_block,
                summary=AssessmentSummary(
                    outcome=OUTCOME_UNABLE_TO_DETERMINE,
                    confidence=CONFIDENCE_LOW,
                    principal_reason=reason,
                    key_limitations=limitations[:3],
                ),
                advisory=advisory,
                repository=base_repo_block,
                evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
                dimensions=dims,
                reasoning_trail=trail,
                assumptions=list(_STANDARD_ASSUMPTIONS),
                limitations=limitations,
                recommendations=_build_recommendations(OUTCOME_UNABLE_TO_DETERMINE, advisory, []),
                warnings=warnings,
                api_usage=api_usage or {},
                test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_UNABLE_TO_DETERMINE),
                errors=errors,
            )

        conf = CONFIDENCE_HIGH
        if tree_truncated or advisory.mapping_method == "heuristic_cpe":
            conf = _cap_confidence(conf, CONFIDENCE_LOW)
        reason = (
            f"{advisory.package_name} ({advisory.ecosystem}) is not declared as a direct dependency; "
            f"no {advisory.ecosystem} manifests were found among supported repository files."
        )
        add_step(reason, status="pass", rule_id="R6-CROSS-ECO")
        limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
        dims = _build_four_dimensions([], [], [], [], OUTCOME_LIKELY_NOT_AFFECTED, conf, reason)
        return AssessmentResult(
            tool=TOOL_NAME,
            version=__version__,
            generated_at=now_iso,
            input=input_block,
            summary=AssessmentSummary(
                outcome=OUTCOME_LIKELY_NOT_AFFECTED,
                confidence=conf,
                principal_reason=reason,
                key_limitations=limitations[:3],
            ),
            advisory=advisory,
            repository=base_repo_block,
            evidence={"version": [], "code_use": [], "configuration": [], "conflicts": [], "modules": []},
            dimensions=dims,
            reasoning_trail=trail,
            assumptions=list(_STANDARD_ASSUMPTIONS),
            limitations=limitations,
            recommendations=_build_recommendations(OUTCOME_LIKELY_NOT_AFFECTED, advisory, []),
            warnings=warnings,
            api_usage=api_usage or {},
            test_case_classification=_classify_test_scenario(advisory, repo_deps, [], tree_truncated, OUTCOME_LIKELY_NOT_AFFECTED),
            errors=errors,
        )

    add_step(
        f"Analysed {len(module_assessments)} {advisory.ecosystem} module(s) across {len(repo_deps.supported_files_found)} supported file(s).",
        status="info",
        rule_id="R5-DISCOVERY",
    )

    all_version_ev: list[dict[str, Any]] = []
    all_code_ev: list[CodeUseEvidence] = []
    all_config_ev: list[ConfigEvidence] = []
    all_conflicts: list[VersionConflict] = []

    for m in module_assessments:
        all_version_ev.append(
            {
                "module_path": m.module_path,
                "ecosystem": m.ecosystem,
                "package_found": m.package_found,
                "transitive_lockfile_only": m.transitive_lockfile_only,
                "transitive_lockfile_version": m.transitive_lockfile_version,
                "package_name": m.package_name_as_written or advisory.package_name,
                "section": m.section,
                "scope": m.scope,
                "declared_constraint": m.declared_constraint,
                "resolved_version": m.resolved_version,
                "version_kind": m.version_kind,
                "source_file": m.version_source_file or m.manifest_file,
                "source_url": m.version_source_url or m.manifest_url,
                "comparison_code": m.comparison_code,
                "comparison": m.version_comparison,
                "outcome": m.outcome,
                "confidence": m.confidence,
            }
        )
        all_code_ev.extend(m.code_evidence)
        all_config_ev.extend(m.config_evidence)
        all_conflicts.extend(m.conflicts)

        ev_urls = [u for u in (m.version_source_url, m.manifest_url, m.lockfile_url) if u]
        if m.conflicts:
            for c in m.conflicts:
                add_step(
                    f"Conflict in module '{m.module_path}': {c.resolution}",
                    [c.url_a, c.url_b],
                    status="warn",
                    rule_id="R7-CONFLICT",
                )
        mod_step_status = (
            "fail"
            if m.outcome == OUTCOME_LIKELY_AFFECTED
            else ("warn" if m.outcome in {OUTCOME_POTENTIALLY_AFFECTED, OUTCOME_UNABLE_TO_DETERMINE} else "pass")
        )
        add_step(f"Module '{m.module_path}': {m.reason}", ev_urls, status=mod_step_status, rule_id="R8-COMPARE")

    winning_module = max(
        module_assessments,
        key=lambda m: (OUTCOME_SEVERITY_ORDER[m.outcome], CONFIDENCE_RANK[m.confidence]),
    )
    overall_outcome = winning_module.outcome
    overall_confidence = winning_module.confidence
    principal_reason = winning_module.reason

    if config_rate_limited or code_rate_limited:
        cap = CONFIDENCE_MEDIUM if winning_module.resolved_version else CONFIDENCE_LOW
        if config_rate_limited and advisory.conditions:
            cap = CONFIDENCE_LOW
        overall_confidence = _cap_confidence(overall_confidence, cap)
        add_step(
            f"Partial assessment: secondary inspection halted due to rate limit/budget; confidence lowered to {overall_confidence}.",
            status="warn",
            rule_id="R4-PARTIAL",
        )

    if all(not m.package_found for m in module_assessments):
        if any(m.transitive_lockfile_only for m in module_assessments):
            trans_m = next(m for m in module_assessments if m.transitive_lockfile_only)
            principal_reason = (
                f"{advisory.package_name} is not declared as a direct dependency in any scanned module "
                f"(informational: transitive (lockfile only) {trans_m.transitive_lockfile_version} in {trans_m.transitive_lockfile_file})."
            )
        else:
            principal_reason = (
                f"{advisory.package_name} is not declared as a direct dependency in any scanned module."
            )

    if advisory.conditions:
        add_step(
            f"Advisory conditions ({len(advisory.conditions)}): evaluated against bounded config files; confidence capped where unverified.",
            status="warn",
            rule_id="R9-CONFIG",
        )
    else:
        add_step("Advisory conditions: none stated.", status="pass", rule_id="R9-CONFIG")

    final_status = (
        "fail"
        if overall_outcome == OUTCOME_LIKELY_AFFECTED
        else ("warn" if overall_outcome in {OUTCOME_POTENTIALLY_AFFECTED, OUTCOME_UNABLE_TO_DETERMINE} else "pass")
    )
    add_step(
        f"Overall outcome: {overall_outcome}. Confidence: {overall_confidence}.",
        status=final_status,
        rule_id="R11-FINAL",
    )

    limitations = _build_global_limitations(advisory, repo_deps, tree_truncated, budget_exceeded)
    assumptions = list(_STANDARD_ASSUMPTIONS)
    if advisory.mapping_method == "heuristic_cpe":
        assumptions.append(
            "Heuristic CPE-to-package mapping assumption: NVD CPE vendor/product was mapped heuristically without structured GHSA/OSV package metadata; confidence is capped at Low."
        )
    dims = _build_four_dimensions(
        module_assessments,
        all_version_ev,
        all_code_ev,
        all_config_ev,
        overall_outcome,
        overall_confidence,
        principal_reason,
        config_rate_limited=config_rate_limited,
        code_rate_limited=code_rate_limited,
    )
    classification = _classify_test_scenario(
        advisory, repo_deps, module_assessments, tree_truncated, overall_outcome
    )

    return AssessmentResult(
        tool=TOOL_NAME,
        version=__version__,
        generated_at=now_iso,
        input=input_block,
        summary=AssessmentSummary(
            outcome=overall_outcome,
            confidence=overall_confidence,
            principal_reason=principal_reason,
            key_limitations=limitations[:3],
        ),
        advisory=advisory,
        repository=base_repo_block,
        evidence={
            "version": all_version_ev,
            "code_use": all_code_ev,
            "configuration": all_config_ev,
            "conflicts": all_conflicts,
            "modules": module_assessments,
        },
        dimensions=dims,
        reasoning_trail=trail,
        assumptions=assumptions,
        limitations=limitations,
        recommendations=_build_recommendations(overall_outcome, advisory, module_assessments),
        warnings=warnings,
        api_usage=api_usage or {},
        test_case_classification=classification,
        errors=errors,
    )
