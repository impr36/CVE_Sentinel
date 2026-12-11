"""Repository dependency discovery, module grouping, lockfile resolution, and conflicts."""

from __future__ import annotations

from dataclasses import dataclass, field
import posixpath
from typing import Callable

from CVE_Tool.models import DependencyRecord, ManifestParseError, VersionConflict
from CVE_Tool.parser.node_parser import parse_package_json, parse_package_lock_full
from CVE_Tool.parser.python_parser import (
    parse_pipfile,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_setup_cfg,
    parse_setup_py,
)
from CVE_Tool.validators import build_github_blob_url
from CVE_Tool.version_engine import does_version_satisfy_constraint

_UNSUPPORTED_DEPENDENCY_FILES = {
    "yarn.lock",
    "pnpm-lock.yaml",
}

_IGNORED_DIRS = {"node_modules", ".venv", "venv", ".git", "dist", "build", "__pycache__", ".pytest_cache"}


@dataclass
class ModuleDependencies:
    """Parsed dependency state for a single repository module folder."""

    module_path: str
    ecosystem: str
    manifests: list[str] = field(default_factory=list)
    manifest_urls: dict[str, str] = field(default_factory=dict)
    lockfiles: list[str] = field(default_factory=list)
    lockfile_urls: dict[str, str] = field(default_factory=dict)
    records: list[DependencyRecord] = field(default_factory=list)
    resolved_lock_versions: dict[str, tuple[str, str, str, str]] = field(
        default_factory=dict
    )  # norm_name -> (orig_name, version, lock_path, lock_url)
    all_lock_versions: dict[str, tuple[str, str, str, str]] = field(
        default_factory=dict
    )  # includes nested transitive entries in lockfiles
    conflicts: list[VersionConflict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class RepositoryDependencies:
    """Aggregated dependency discovery across all repository modules."""

    modules: list[ModuleDependencies] = field(default_factory=list)
    supported_files_found: list[str] = field(default_factory=list)
    skipped_unsupported_files: list[str] = field(default_factory=list)
    malformed_files: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _is_ignored_path(path: str) -> bool:
    parts = path.split("/")
    return any(part in _IGNORED_DIRS for part in parts[:-1])


def _is_requirements_or_constraints(filename: str) -> bool:
    lower = filename.lower()
    return (lower.startswith("requirements") or lower.startswith("constraints")) and lower.endswith(".txt")


def _classify_file(path: str) -> tuple[str | None, str | None]:
    if _is_ignored_path(path):
        return None, None
    name = posixpath.basename(path)
    if _is_requirements_or_constraints(name) or name in {"pyproject.toml", "Pipfile", "setup.py", "setup.cfg"}:
        return "PyPI", "manifest"
    if name in {"poetry.lock", "Pipfile.lock"}:
        return "PyPI", "lockfile"
    if name == "package.json":
        return "npm", "manifest"
    if name in {"package-lock.json", "npm-shrinkwrap.json"}:
        return "npm", "lockfile"
    if name in _UNSUPPORTED_DEPENDENCY_FILES:
        return None, "unsupported"
    return None, None


def analyze_repository_dependencies(
    paths: list[str],
    owner: str,
    repo: str,
    commit_sha: str,
    fetch_file: Callable[[str], str],
    target_ecosystem: str | None = None,
) -> RepositoryDependencies:
    """Discover, fetch, and parse supported manifest and lock files per module."""
    result = RepositoryDependencies()
    grouped: dict[tuple[str, str], dict[str, list[str]]] = {}

    for path in sorted(paths):
        eco, kind = _classify_file(path)
        if kind == "unsupported":
            result.skipped_unsupported_files.append(path)
            continue
        if eco is None or kind is None:
            continue

        result.supported_files_found.append(path)
        if target_ecosystem and eco != target_ecosystem:
            continue

        module_dir = posixpath.dirname(path) or "."
        bucket = grouped.setdefault((module_dir, eco), {"manifests": [], "lockfiles": []})
        if kind == "manifest":
            bucket["manifests"].append(path)
        else:
            bucket["lockfiles"].append(path)

    for (module_dir, eco), files in sorted(grouped.items()):
        if not files["manifests"] and not files["lockfiles"]:
            continue

        mod = ModuleDependencies(module_path=module_dir, ecosystem=eco)
        for m_path in files["manifests"]:
            m_url = build_github_blob_url(owner, repo, commit_sha, m_path)
            try:
                content = fetch_file(m_path)
                base = posixpath.basename(m_path)
                if eco == "PyPI" and _is_requirements_or_constraints(base):
                    recs, req_notes = parse_requirements_txt(content, m_path, m_url, module_dir)
                    mod.records.extend(recs)
                    mod.notes.extend(req_notes)
                elif eco == "PyPI" and base == "pyproject.toml":
                    mod.records.extend(parse_pyproject_toml(content, m_path, m_url, module_dir))
                elif eco == "PyPI" and base == "Pipfile":
                    mod.records.extend(parse_pipfile(content, m_path, m_url, module_dir))
                elif eco == "PyPI" and base == "setup.cfg":
                    mod.records.extend(parse_setup_cfg(content, m_path, m_url, module_dir))
                elif eco == "PyPI" and base == "setup.py":
                    recs, py_notes = parse_setup_py(content, m_path, m_url, module_dir)
                    mod.records.extend(recs)
                    mod.notes.extend(py_notes)
                elif eco == "npm" and base == "package.json":
                    mod.records.extend(parse_package_json(content, m_path, m_url, module_dir))

                mod.manifests.append(m_path)
                mod.manifest_urls[m_path] = m_url
            except ManifestParseError as exc:
                result.malformed_files.append({"path": m_path, "url": m_url, "reason": exc.reason})
            except Exception as exc:
                result.malformed_files.append({"path": m_path, "url": m_url, "reason": str(exc)})

        for l_path in files["lockfiles"]:
            l_url = build_github_blob_url(owner, repo, commit_sha, l_path)
            try:
                content = fetch_file(l_path)
                base = posixpath.basename(l_path)
                if eco == "PyPI" and base == "poetry.lock":
                    top = parse_poetry_lock(content, l_path)
                    all_pkgs = top
                elif eco == "PyPI" and base == "Pipfile.lock":
                    top = parse_pipfile_lock(content, l_path)
                    all_pkgs = top
                elif eco == "npm" and base in {"package-lock.json", "npm-shrinkwrap.json"}:
                    top, all_pkgs = parse_package_lock_full(content, l_path)
                else:
                    top, all_pkgs = {}, {}

                for norm_name, (orig_name, ver) in top.items():
                    mod.resolved_lock_versions[norm_name] = (orig_name, ver, l_path, l_url)
                for norm_name, (orig_name, ver) in all_pkgs.items():
                    mod.all_lock_versions.setdefault(norm_name, (orig_name, ver, l_path, l_url))

                mod.lockfiles.append(l_path)
                mod.lockfile_urls[l_path] = l_url
            except ManifestParseError as exc:
                result.malformed_files.append({"path": l_path, "url": l_url, "reason": exc.reason})
            except Exception as exc:
                result.malformed_files.append({"path": l_path, "url": l_url, "reason": str(exc)})

        if mod.manifests or mod.lockfiles:
            result.modules.append(mod)
            result.notes.extend(mod.notes)

    return result


def resolve_package_in_module(
    mod: ModuleDependencies,
    normalized_package_name: str,
) -> tuple[
    list[DependencyRecord],
    str | None,
    str | None,
    str | None,
    str | None,
    list[VersionConflict],
    tuple[str, str, str, str] | None,
]:
    """Inspect a module for the target direct dependency, resolved version, conflicts, or transitive lockfile hit."""
    matches = [r for r in mod.records if r.normalized_name == normalized_package_name]
    if not matches:
        trans_hit = mod.all_lock_versions.get(normalized_package_name)
        return [], None, None, None, None, [], trans_hit

    conflicts: list[VersionConflict] = []

    if len(matches) > 1:
        pins = [
            (r.source_file, r.source_url, r.resolved_version or r.declared_constraint or "unpinned")
            for r in matches
        ]
        if len({p[2] for p in pins}) > 1:
            conflicts.append(
                VersionConflict(
                    module_path=mod.module_path,
                    package_name=matches[0].package_name,
                    kind="same_priority_disagreement",
                    file_a=pins[0][0],
                    url_a=pins[0][1],
                    value_a=pins[0][2],
                    file_b=pins[1][0],
                    url_b=pins[1][1],
                    value_b=pins[1][2],
                    resolution="Multiple manifest declarations disagree; conservative evaluation applied.",
                )
            )

    primary = matches[0]
    declared_constraint = primary.declared_constraint
    lock_entry = mod.resolved_lock_versions.get(normalized_package_name) or mod.all_lock_versions.get(
        normalized_package_name
    )

    if lock_entry is not None:
        _, lock_ver, lock_file, lock_url = lock_entry
        for rec in matches:
            rec.lockfile_file = lock_file
            rec.lockfile_url = lock_url

        for rec in matches:
            if rec.resolved_version and rec.resolved_version != lock_ver:
                conflicts.append(
                    VersionConflict(
                        module_path=mod.module_path,
                        package_name=rec.package_name,
                        kind="lockfile_vs_manifest",
                        file_a=lock_file,
                        url_a=lock_url,
                        value_a=lock_ver,
                        file_b=rec.source_file,
                        url_b=rec.source_url,
                        value_b=rec.declared_constraint or rec.resolved_version,
                        resolution=f"Lockfile {lock_file} ({lock_ver}) preferred over manifest {rec.source_file}.",
                    )
                )
            elif rec.declared_constraint and not rec.is_unparseable:
                satisfies = does_version_satisfy_constraint(lock_ver, rec.declared_constraint, mod.ecosystem)
                if satisfies is False:
                    conflicts.append(
                        VersionConflict(
                            module_path=mod.module_path,
                            package_name=rec.package_name,
                            kind="stale_lockfile",
                            file_a=lock_file,
                            url_a=lock_url,
                            value_a=lock_ver,
                            file_b=rec.source_file,
                            url_b=rec.source_url,
                            value_b=rec.declared_constraint,
                            resolution=f"Lockfile {lock_file} ({lock_ver}) does not satisfy manifest constraint {rec.declared_constraint} (stale lockfile).",
                        )
                    )

        return matches, declared_constraint, lock_ver, lock_file, lock_url, conflicts, None

    if primary.resolved_version:
        return (
            matches,
            declared_constraint,
            primary.resolved_version,
            primary.source_file,
            primary.source_url,
            conflicts,
            None,
        )

    return matches, declared_constraint, None, primary.source_file, primary.source_url, conflicts, None
