"""Parsers for Python dependency manifests and lockfiles.

Supported files (static parse only, never executed):
- requirements*.txt / constraints*.txt
- pyproject.toml (PEP 621 & Poetry)
- poetry.lock
- Pipfile & Pipfile.lock
- setup.py (AST static inspection) & setup.cfg (ConfigParser)
"""

from __future__ import annotations

import ast
import configparser
import json
import re
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

from CVE_Tool.models import DependencyRecord, ManifestParseError
from CVE_Tool.validators import normalize_package_name

_REQ_HEAD_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")
_EXACT_PIN_RE = re.compile(r"^==\s*([^,;\s]+)$")
_URL_SCHEME_RE = re.compile(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:|ssh://)", re.IGNORECASE)


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].strip()
    return line.strip()


def _merge_continuation_lines(content: str) -> list[str]:
    merged: list[str] = []
    buffer = ""
    for raw_line in content.splitlines():
        line = raw_line.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1].rstrip() + " "
        else:
            if buffer:
                merged.append(buffer + line.lstrip())
                buffer = ""
            else:
                merged.append(line)
    if buffer:
        merged.append(buffer.strip())
    return merged


def _infer_scope(section: str, file_path: str) -> str:
    lower_sec = section.lower()
    lower_path = file_path.lower()
    if any(tok in lower_sec for tok in ("dev", "test", "lint", "doc")) or any(
        tok in lower_path for tok in ("dev", "test")
    ):
        return "dev"
    if "optional" in lower_sec or "extras" in lower_sec:
        return "optional"
    return "runtime"


def _parse_pep508_spec(
    spec_str: str,
    module_path: str,
    file_path: str,
    file_url: str,
    section: str = "dependencies",
    scope: str | None = None,
) -> DependencyRecord | None:
    cleaned = spec_str.strip()
    if not cleaned:
        return None

    resolved_scope = scope or _infer_scope(section, file_path)
    marker: str | None = None
    if ";" in cleaned:
        req_part, marker_part = cleaned.split(";", 1)
        cleaned = req_part.strip()
        marker = marker_part.strip() or None

    if " @ " in cleaned:
        pkg_part, url_part = cleaned.split(" @ ", 1)
        head = _REQ_HEAD_RE.match(pkg_part.strip())
        if not head:
            return None
        pkg_name = head.group(1)
        return DependencyRecord(
            module_path=module_path,
            ecosystem="PyPI",
            package_name=pkg_name,
            normalized_name=normalize_package_name(pkg_name, "PyPI"),
            section=section,
            scope=resolved_scope,
            declared_constraint=cleaned,
            version_kind="unknown",
            source_file=file_path,
            source_url=file_url,
            is_unparseable=True,
            unparseable_reason=f"uses a non-registry or direct URL source ({url_part.strip()})",
            environment_marker=marker,
        )

    if _URL_SCHEME_RE.match(cleaned) or cleaned.startswith(("./", "../", "/")):
        return DependencyRecord(
            module_path=module_path,
            ecosystem="PyPI",
            package_name=cleaned,
            normalized_name=cleaned.lower(),
            section=section,
            scope=resolved_scope,
            declared_constraint=cleaned,
            version_kind="unknown",
            source_file=file_path,
            source_url=file_url,
            is_unparseable=True,
            unparseable_reason=f"uses a direct path or VCS source ({cleaned})",
            environment_marker=marker,
        )

    head = _REQ_HEAD_RE.match(cleaned)
    if not head:
        return None

    pkg_name = head.group(1)
    rest = head.group(2).strip()
    rest_tokens = [tok for tok in rest.split() if not tok.startswith("--")]
    constraint = " ".join(rest_tokens).strip()

    if constraint.startswith("(") and constraint.endswith(")"):
        constraint = constraint[1:-1].strip()

    if not constraint:
        return DependencyRecord(
            module_path=module_path,
            ecosystem="PyPI",
            package_name=pkg_name,
            normalized_name=normalize_package_name(pkg_name, "PyPI"),
            section=section,
            scope=resolved_scope,
            declared_constraint=None,
            resolved_version=None,
            version_kind="unknown",
            source_file=file_path,
            source_url=file_url,
            is_unpinned=True,
            environment_marker=marker,
        )

    exact_match = _EXACT_PIN_RE.match(constraint)
    resolved: str | None = None
    if exact_match and not exact_match.group(1).endswith(".*"):
        resolved = exact_match.group(1).strip()

    return DependencyRecord(
        module_path=module_path,
        ecosystem="PyPI",
        package_name=pkg_name,
        normalized_name=normalize_package_name(pkg_name, "PyPI"),
        section=section,
        scope=resolved_scope,
        declared_constraint=constraint,
        resolved_version=resolved,
        version_kind="resolved" if resolved else "declared",
        source_file=file_path,
        source_url=file_url,
        environment_marker=marker,
    )


def parse_requirements_txt(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> tuple[list[DependencyRecord], list[str]]:
    """Parse requirements*.txt or constraints*.txt into DependencyRecord items."""
    records: list[DependencyRecord] = []
    notes: list[str] = []

    for line in _merge_continuation_lines(content):
        stripped = _strip_inline_comment(line)
        if not stripped:
            continue

        lowered = stripped.lower()
        if lowered.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            notes.append(f"{file_path}: external include/constraint directive '{stripped}' is not resolved.")
            continue
        if stripped.startswith(("-e ", "--editable ")):
            target = stripped.split(None, 1)[1] if len(stripped.split(None, 1)) > 1 else stripped
            records.append(
                DependencyRecord(
                    module_path=module_path,
                    ecosystem="PyPI",
                    package_name=target,
                    normalized_name=target.lower(),
                    section="dependencies",
                    scope=_infer_scope("dependencies", file_path),
                    declared_constraint=stripped,
                    version_kind="unknown",
                    source_file=file_path,
                    source_url=file_url,
                    is_unparseable=True,
                    unparseable_reason=f"editable local/VCS requirement ({stripped})",
                )
            )
            continue
        if stripped.startswith("-"):
            continue

        rec = _parse_pep508_spec(stripped, module_path, file_path, file_url, section="dependencies")
        if rec is not None:
            records.append(rec)

    return records, notes


def _poetry_spec_to_str(spec: Any) -> tuple[str | None, bool, str | None]:
    if isinstance(spec, str):
        val = spec.strip()
        if val in {"", "*"}:
            return None, False, None
        return val, False, None

    if isinstance(spec, dict):
        for non_registry_key in ("git", "path", "url"):
            if non_registry_key in spec:
                return (
                    f"{non_registry_key}:{spec[non_registry_key]}",
                    True,
                    f"uses a non-registry ({non_registry_key}) source",
                )
        version_val = spec.get("version")
        if isinstance(version_val, str):
            val = version_val.strip()
            if val in {"", "*"}:
                return None, False, None
            return val, False, None
        return None, False, None

    return None, True, "unsupported Poetry dependency format"


def parse_pyproject_toml(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> list[DependencyRecord]:
    """Parse PEP 621 and Poetry dependencies from pyproject.toml."""
    try:
        data = tomllib.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid TOML ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "TOML root is not a table")

    records: list[DependencyRecord] = []

    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies", [])
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, str):
                    rec = _parse_pep508_spec(
                        item, module_path, file_path, file_url, section="project.dependencies", scope="runtime"
                    )
                    if rec is not None:
                        records.append(rec)

        opt_deps = project.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for group_name, items in opt_deps.items():
                if isinstance(items, list):
                    scope = "dev" if any(t in group_name.lower() for t in ("dev", "test")) else "optional"
                    for item in items:
                        if isinstance(item, str):
                            rec = _parse_pep508_spec(
                                item,
                                module_path,
                                file_path,
                                file_url,
                                section=f"project.optional-dependencies.{group_name}",
                                scope=scope,
                            )
                            if rec is not None:
                                records.append(rec)

    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        poetry_tables: list[tuple[str, Any, str]] = [
            ("tool.poetry.dependencies", poetry.get("dependencies"), "runtime"),
            ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies"), "dev"),
        ]
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, group_data in groups.items():
                if isinstance(group_data, dict):
                    scope = "dev" if any(t in group_name.lower() for t in ("dev", "test")) else "optional"
                    poetry_tables.append(
                        (f"tool.poetry.group.{group_name}.dependencies", group_data.get("dependencies"), scope)
                    )

        for section_name, table, scope in poetry_tables:
            if not isinstance(table, dict):
                continue
            for pkg_name, raw_spec in table.items():
                if pkg_name.lower() == "python":
                    continue
                constraint, unparseable, reason = _poetry_spec_to_str(raw_spec)
                marker = raw_spec.get("markers") if isinstance(raw_spec, dict) else None
                exact_resolved: str | None = None
                if constraint and not unparseable:
                    exact_match = _EXACT_PIN_RE.match(constraint)
                    if exact_match:
                        exact_resolved = exact_match.group(1)
                    elif re.match(r"^\d+(?:\.\d+)*(?:(?:a|b|rc|post|dev)\d*)?$", constraint):
                        exact_resolved = constraint

                records.append(
                    DependencyRecord(
                        module_path=module_path,
                        ecosystem="PyPI",
                        package_name=pkg_name,
                        normalized_name=normalize_package_name(pkg_name, "PyPI"),
                        section=section_name,
                        scope=scope,
                        declared_constraint=constraint,
                        resolved_version=exact_resolved,
                        version_kind="resolved" if exact_resolved else ("unknown" if unparseable or constraint is None else "declared"),
                        source_file=file_path,
                        source_url=file_url,
                        is_unpinned=(constraint is None and not unparseable),
                        is_unparseable=unparseable,
                        unparseable_reason=reason,
                        environment_marker=marker if isinstance(marker, str) else None,
                    )
                )

    return records


def parse_poetry_lock(content: str, file_path: str) -> dict[str, tuple[str, str]]:
    """Parse poetry.lock and return {normalized_name: (original_name, resolved_version)}."""
    try:
        data = tomllib.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid TOML ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "TOML root is not a table")

    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ManifestParseError(file_path, "'package' entry is not a list")

    resolved: dict[str, tuple[str, str]] = {}
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        version = entry.get("version")
        if isinstance(name, str) and isinstance(version, str) and name.strip() and version.strip():
            norm = normalize_package_name(name, "PyPI")
            resolved[norm] = (name.strip(), version.strip())

    return resolved


def parse_pipfile(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> list[DependencyRecord]:
    """Parse Pipfile ([packages] and [dev-packages]) using TOML."""
    try:
        data = tomllib.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid TOML ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "Pipfile root is not a table")

    records: list[DependencyRecord] = []
    for section, scope in (("packages", "runtime"), ("dev-packages", "dev")):
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        for pkg_name, raw_spec in table.items():
            constraint, unparseable, reason = _poetry_spec_to_str(raw_spec)
            exact_resolved: str | None = None
            if constraint and not unparseable:
                m = _EXACT_PIN_RE.match(constraint)
                if m and not m.group(1).endswith(".*"):
                    exact_resolved = m.group(1)
            records.append(
                DependencyRecord(
                    module_path=module_path,
                    ecosystem="PyPI",
                    package_name=pkg_name,
                    normalized_name=normalize_package_name(pkg_name, "PyPI"),
                    section=section,
                    scope=scope,
                    declared_constraint=constraint,
                    resolved_version=exact_resolved,
                    version_kind="resolved" if exact_resolved else ("declared" if constraint else "unknown"),
                    source_file=file_path,
                    source_url=file_url,
                    is_unpinned=(constraint is None and not unparseable),
                    is_unparseable=unparseable,
                    unparseable_reason=reason,
                )
            )
    return records


def parse_pipfile_lock(content: str, file_path: str) -> dict[str, tuple[str, str]]:
    """Parse Pipfile.lock JSON ('default' and 'develop' sections)."""
    try:
        data = json.loads(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid JSON ({exc})") from exc

    if not isinstance(data, dict):
        raise ManifestParseError(file_path, "Pipfile.lock root is not an object")

    resolved: dict[str, tuple[str, str]] = {}
    for section in ("default", "develop"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for pkg_name, meta in entries.items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if isinstance(ver, str) and ver.strip():
                clean_ver = ver.strip().lstrip("=")
                norm = normalize_package_name(pkg_name, "PyPI")
                resolved[norm] = (pkg_name, clean_ver)
    return resolved


def parse_setup_cfg(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> list[DependencyRecord]:
    """Static ConfigParser extraction for setup.cfg [options] install_requires."""
    parser = configparser.ConfigParser()
    try:
        parser.read_string(content)
    except Exception as exc:
        raise ManifestParseError(file_path, f"invalid INI/setup.cfg ({exc})") from exc

    records: list[DependencyRecord] = []
    if parser.has_section("options") and parser.has_option("options", "install_requires"):
        raw = parser.get("options", "install_requires")
        for line in raw.splitlines():
            cleaned = _strip_inline_comment(line)
            if cleaned:
                rec = _parse_pep508_spec(
                    cleaned, module_path, file_path, file_url, section="options.install_requires", scope="runtime"
                )
                if rec is not None:
                    records.append(rec)

    if parser.has_section("options.extras_require"):
        for group, raw in parser.items("options.extras_require"):
            scope = "dev" if any(t in group.lower() for t in ("dev", "test")) else "optional"
            for line in raw.splitlines():
                cleaned = _strip_inline_comment(line)
                if cleaned:
                    rec = _parse_pep508_spec(
                        cleaned,
                        module_path,
                        file_path,
                        file_url,
                        section=f"options.extras_require.{group}",
                        scope=scope,
                    )
                    if rec is not None:
                        records.append(rec)
    return records


def _extract_ast_string_list(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [
            elt.value
            for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        ]
    return []


def parse_setup_py(
    content: str,
    file_path: str,
    file_url: str,
    module_path: str = ".",
) -> tuple[list[DependencyRecord], list[str]]:
    """Best-effort static AST extraction from setup.py (never executed)."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError as exc:
        raise ManifestParseError(file_path, f"invalid Python syntax ({exc})") from exc

    records: list[DependencyRecord] = []
    notes = [f"{file_path}: parsed statically via AST (dynamic setup.py expressions are not executed)."]

    # Collect simple top-level list assignments like INSTALL_REQUIRES = [...]
    var_lists: dict[str, list[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            vals = _extract_ast_string_list(stmt.value)
            if vals:
                var_lists[stmt.targets[0].id] = vals

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn_name = ""
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr
        if fn_name != "setup":
            continue

        for kw in node.keywords:
            if kw.arg == "install_requires":
                items = _extract_ast_string_list(kw.value)
                if not items and isinstance(kw.value, ast.Name):
                    items = var_lists.get(kw.value.id, [])
                for item in items:
                    rec = _parse_pep508_spec(
                        item, module_path, file_path, file_url, section="setup.install_requires", scope="runtime"
                    )
                    if rec is not None:
                        records.append(rec)
            elif kw.arg == "extras_require" and isinstance(kw.value, ast.Dict):
                for k_node, v_node in zip(kw.value.keys, kw.value.values):
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        group = k_node.value
                        scope = "dev" if any(t in group.lower() for t in ("dev", "test")) else "optional"
                        for item in _extract_ast_string_list(v_node):
                            rec = _parse_pep508_spec(
                                item,
                                module_path,
                                file_path,
                                file_url,
                                section=f"setup.extras_require.{group}",
                                scope=scope,
                            )
                            if rec is not None:
                                records.append(rec)

    return records, notes
