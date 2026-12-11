"""Parsers for Node.js dependency manifests and lockfiles.

Supported files:
- package.json
- package-lock.json (lockfileVersion 1, 2, and 3)
- npm-shrinkwrap.json
"""

from __future__ import annotations

import json
import re

from CVE_Tool.models import DependencyRecord, ManifestParseError
from CVE_Tool.validators import normalize_package_name

_EXACT_SEMVER_RE = re.compile(r"^=?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
_NON_REGISTRY_RE = re.compile(
    r"^(git\+|git://|github:|gitlab:|bitbucket:|https?://|file:|link:|workspace:|npm:)",
    re.IGNORECASE,
)

_PACKAGE_JSON_SECTION_SCOPES: tuple[tuple[str, str], ...] = (
    ("dependencies", "runtime"),
    ("devDependencies", "dev"),
    ("peerDependencies", "peer"),
    ("optionalDependencies", "optional"),
)


def parse_package_json(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> list[DependencyRecord]:
    """Parse direct dependencies and scopes from a Node.js package.json file."""
    try:
        data = json.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid JSON ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "JSON root is not an object")

    records: list[DependencyRecord] = []
    for section, scope in _PACKAGE_JSON_SECTION_SCOPES:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg_name, raw_spec in deps.items():
            if not isinstance(pkg_name, str) or not pkg_name.strip():
                continue
            spec_str = raw_spec.strip() if isinstance(raw_spec, str) else ""

            if not spec_str or spec_str in {"*", "latest", "next"}:
                records.append(
                    DependencyRecord(
                        module_path=module_path,
                        ecosystem="npm",
                        package_name=pkg_name,
                        normalized_name=normalize_package_name(pkg_name, "npm"),
                        section=section,
                        scope=scope,
                        declared_constraint=spec_str or None,
                        version_kind="unknown",
                        source_file=file_path,
                        source_url=file_url,
                        is_unpinned=True,
                    )
                )
                continue

            if _NON_REGISTRY_RE.match(spec_str):
                records.append(
                    DependencyRecord(
                        module_path=module_path,
                        ecosystem="npm",
                        package_name=pkg_name,
                        normalized_name=normalize_package_name(pkg_name, "npm"),
                        section=section,
                        scope=scope,
                        declared_constraint=spec_str,
                        version_kind="unknown",
                        source_file=file_path,
                        source_url=file_url,
                        is_unparseable=True,
                        unparseable_reason=f"uses a non-registry source ({spec_str})",
                    )
                )
                continue

            exact_match = _EXACT_SEMVER_RE.match(spec_str)
            resolved = exact_match.group(1) if exact_match else None

            records.append(
                DependencyRecord(
                    module_path=module_path,
                    ecosystem="npm",
                    package_name=pkg_name,
                    normalized_name=normalize_package_name(pkg_name, "npm"),
                    section=section,
                    scope=scope,
                    declared_constraint=spec_str,
                    resolved_version=resolved,
                    version_kind="resolved" if resolved else "declared",
                    source_file=file_path,
                    source_url=file_url,
                )
            )

    return records


def parse_package_lock_full(
    content: str,
    file_path: str,
) -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    """Parse package-lock.json or npm-shrinkwrap.json (v1/v2/v3).

    Returns (top_level_packages, all_lockfile_packages), where each maps
    normalized_name -> (original_name, resolved_version).
    """
    try:
        data = json.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid JSON ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "JSON root is not an object")

    top_level: dict[str, tuple[str, str]] = {}
    all_packages: dict[str, tuple[str, str]] = {}

    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_key, meta in packages.items():
            if not isinstance(pkg_key, str) or not isinstance(meta, dict):
                continue
            if not pkg_key.startswith("node_modules/"):
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version.strip():
                continue

            if "/node_modules/" in pkg_key:
                # Nested transitive dependency (e.g. node_modules/a/node_modules/minimist)
                pkg_name = pkg_key.rsplit("node_modules/", 1)[-1]
                if pkg_name:
                    norm = normalize_package_name(pkg_name, "npm")
                    all_packages.setdefault(norm, (pkg_name, version.strip()))
            else:
                rel_name = pkg_key[len("node_modules/") :]
                if rel_name:
                    norm = normalize_package_name(rel_name, "npm")
                    top_level[norm] = (rel_name, version.strip())
                    all_packages[norm] = (rel_name, version.strip())

    def _walk_v1_deps(deps_map: dict, is_top: bool) -> None:
        for pkg_name, meta in deps_map.items():
            if not isinstance(pkg_name, str) or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and version.strip():
                norm = normalize_package_name(pkg_name, "npm")
                if is_top:
                    top_level.setdefault(norm, (pkg_name, version.strip()))
                all_packages.setdefault(norm, (pkg_name, version.strip()))
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                _walk_v1_deps(nested, is_top=False)

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        _walk_v1_deps(deps, is_top=True)

    return top_level, all_packages


def parse_package_lock_json(content: str, file_path: str) -> dict[str, tuple[str, str]]:
    """Return top-level resolved package versions from package-lock.json / npm-shrinkwrap.json."""
    top_level, _ = parse_package_lock_full(content, file_path)
    return top_level
