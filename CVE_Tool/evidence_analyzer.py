"""Bounded static code-use and configuration evidence inspector (R9)."""

from __future__ import annotations

import posixpath
import re
from typing import Callable

from CVE_Tool.models import (
    Advisory,
    CodeUseEvidence,
    ConfigEvidence,
    DependencyRecord,
    RateLimited,
)
from CVE_Tool.validators import build_github_blob_url

MAX_SOURCE_FILES_PER_MODULE = 12
MAX_CODE_MATCHES_PER_MODULE = 12
MAX_CONFIG_FILES_INSPECTED = 8

_IGNORED_SOURCE_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    ".git",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
}

_PYPI_IMPORT_ALIASES: dict[str, list[str]] = {
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
    "pillow": ["PIL"],
    "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"],
    "attrs": ["attr"],
    "pyjwt": ["jwt"],
    "python-dotenv": ["dotenv"],
    "pycryptodome": ["Crypto"],
    "opencv-python": ["cv2"],
}


def _candidate_import_names(package_name: str, normalized_name: str, ecosystem: str) -> list[str]:
    names: list[str] = [package_name]
    if ecosystem == "PyPI":
        underscore_name = normalized_name.replace("-", "_")
        if underscore_name not in names:
            names.append(underscore_name)
        for alias in _PYPI_IMPORT_ALIASES.get(normalized_name, []):
            if alias not in names:
                names.append(alias)
    return names


def _select_module_source_files(
    paths: list[str],
    module_path: str,
    ecosystem: str,
    limit: int = MAX_SOURCE_FILES_PER_MODULE,
) -> list[str]:
    exts = (".py",) if ecosystem == "PyPI" else (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
    prefix = "" if module_path == "." else f"{module_path}/"

    candidates: list[str] = []
    for path in sorted(paths):
        if prefix and not path.startswith(prefix):
            continue
        parts = path.split("/")
        if any(p in _IGNORED_SOURCE_DIRS for p in parts[:-1]):
            continue
        if not path.lower().endswith(exts):
            continue
        candidates.append(path)

    def _priority(p: str) -> tuple[int, int, str]:
        base = posixpath.basename(p).lower()
        is_test = 1 if ("test" in p.lower().split("/")) or base.startswith("test_") else 0
        is_entry = 0 if base in {"app.py", "main.py", "index.js", "index.ts", "server.js", "server.ts", "__init__.py"} else 1
        return (is_test, is_entry, p)

    candidates.sort(key=_priority)
    return candidates[:limit]


def _select_config_files(paths: list[str], limit: int = MAX_CONFIG_FILES_INSPECTED) -> list[str]:
    """Identify likely configuration files anywhere in the repository tree."""
    selected: list[str] = []
    for path in sorted(paths):
        parts = path.split("/")
        if any(p in _IGNORED_SOURCE_DIRS for p in parts[:-1]):
            continue
        base = posixpath.basename(path).lower()
        lower_path = path.lower()
        is_match = (
            base in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env.example", ".env.sample"}
            or (base.startswith("settings") and base.endswith((".py", ".json", ".yml", ".yaml", ".toml")))
            or base.startswith(("next.config.", "webpack.config.", "express.config."))
            or ("/config/" in f"/{lower_path}" and base.endswith((".json", ".yml", ".yaml", ".toml")))
            or (lower_path.startswith(".github/workflows/") and base.endswith((".yml", ".yaml")))
        )
        if is_match:
            selected.append(path)
    return selected[:limit]


def inspect_code_use_evidence(
    paths: list[str],
    module_path: str,
    ecosystem: str,
    package_name: str,
    normalized_name: str,
    owner: str,
    repo: str,
    commit_sha: str,
    fetch_file: Callable[[str], str],
    affected_symbols: list[str] | None = None,
) -> list[CodeUseEvidence]:
    """Inspect a bounded set of module source files for imports and vulnerable-symbol usages."""
    if not package_name:
        return []

    source_files = _select_module_source_files(paths, module_path, ecosystem)
    if not source_files:
        return []

    import_names = _candidate_import_names(package_name, normalized_name, ecosystem)
    escaped_imports = [re.escape(sym) for sym in import_names]
    if ecosystem == "PyPI":
        import_pattern = re.compile(
            r"^\s*(?:import|from)\s+(" + "|".join(escaped_imports) + r")\b",
            re.IGNORECASE,
        )
    else:
        import_pattern = re.compile(
            r"""(?:require\(\s*['"]|from\s+['"]|import\s+['"])(""" + "|".join(escaped_imports) + r""")(?:['"/])""",
            re.IGNORECASE,
        )

    clean_symbols = [s for s in (affected_symbols or []) if s and len(s) >= 3]
    symbol_pattern = (
        re.compile(r"\b(" + "|".join(re.escape(s) for s in clean_symbols) + r")\b")
        if clean_symbols
        else None
    )

    evidence: list[CodeUseEvidence] = []
    for file_path in source_files:
        try:
            content = fetch_file(file_path)
        except RateLimited:
            raise
        except Exception:
            continue
        file_url = build_github_blob_url(owner, repo, commit_sha, file_path)
        for line_no, line in enumerate(content.splitlines(), start=1):
            sym_match = symbol_pattern.search(line) if symbol_pattern else None
            imp_match = import_pattern.search(line)
            if sym_match and (imp_match or not line.lstrip().startswith(("#", "//"))):
                evidence.append(
                    CodeUseEvidence(
                        file_path=file_path,
                        file_url=file_url,
                        line_number=line_no,
                        snippet=line.strip()[:200],
                        matched_symbol=sym_match.group(1),
                        match_scope="vulnerable_symbol",
                    )
                )
            elif imp_match:
                evidence.append(
                    CodeUseEvidence(
                        file_path=file_path,
                        file_url=file_url,
                        line_number=line_no,
                        snippet=line.strip()[:200],
                        matched_symbol=imp_match.group(1),
                        match_scope="package_only",
                    )
                )
            if len(evidence) >= MAX_CODE_MATCHES_PER_MODULE:
                return evidence
    return evidence


def _extract_condition_tokens(condition_desc: str) -> list[str]:
    """Extract candidate flag/setting/OS tokens from an advisory condition description."""
    tokens: list[str] = []
    # Quoted or uppercase/snake_case flags like DEBUG, FEATURE_X, allow_redirects, template
    for m in re.finditer(r"`([A-Za-z0-9_.-]+)`|\"([A-Za-z0-9_.-]+)\"|'([A-Za-z0-9_.-]+)'|\b([A-Z][A-Z0-9_]{2,})\b|\b([a-z]+_[a-z0-9_]+)\b", condition_desc):
        tok = next((g for g in m.groups() if g), "")
        if tok and tok not in tokens:
            tokens.append(tok)
    return tokens


def inspect_configuration_evidence(
    advisory: Advisory,
    matching_records: list[DependencyRecord],
    repo_paths: list[str],
    owner: str,
    repo: str,
    commit_sha: str,
    fetch_file: Callable[[str], str],
) -> list[ConfigEvidence]:
    """Evaluate advisory conditions and dependency markers against bounded repo config files."""
    evidence: list[ConfigEvidence] = []
    config_files = _select_config_files(repo_paths)

    loaded_configs: list[tuple[str, str, str]] = []
    for cfg_path in config_files:
        try:
            content = fetch_file(cfg_path)
            url = build_github_blob_url(owner, repo, commit_sha, cfg_path)
            loaded_configs.append((cfg_path, url, content))
        except RateLimited:
            raise
        except Exception:
            continue

    for cond in advisory.conditions:
        lower_desc = cond.description.lower()
        matched_item: ConfigEvidence | None = None

        # 1. Check platform condition against Dockerfile / CI workflow
        if cond.kind == "platform":
            for cfg_path, cfg_url, content in loaded_configs:
                base = posixpath.basename(cfg_path).lower()
                if base == "dockerfile":
                    for line_no, line in enumerate(content.splitlines(), start=1):
                        if line.strip().upper().startswith("FROM "):
                            img_lower = line.lower()
                            if "windows" in lower_desc and any(k in img_lower for k in ("python:", "node:", "alpine", "debian", "ubuntu")):
                                matched_item = ConfigEvidence(
                                    condition=cond.description,
                                    status="contradicted",
                                    verifiable=True,
                                    file_path=cfg_path,
                                    file_url=cfg_url,
                                    line_number=line_no,
                                    snippet=line.strip()[:200],
                                    note=f"Dockerfile targets a Linux container base image ({line.strip()}), whereas the advisory targets Windows.",
                                )
                                break
                            if "windows" in lower_desc and any(k in img_lower for k in ("windows", "nanoserver", "servercore")):
                                matched_item = ConfigEvidence(
                                    condition=cond.description,
                                    status="confirmed",
                                    verifiable=True,
                                    file_path=cfg_path,
                                    file_url=cfg_url,
                                    line_number=line_no,
                                    snippet=line.strip()[:200],
                                    note="Dockerfile explicitly targets a Windows base image.",
                                )
                                break
                if matched_item:
                    break

        # 2. Check explicit setting/flag tokens in inspected config files
        if matched_item is None:
            tokens = _extract_condition_tokens(cond.description)
            for tok in tokens:
                tok_re = re.compile(rf"\b{re.escape(tok)}\b", re.IGNORECASE)
                for cfg_path, cfg_url, content in loaded_configs:
                    for line_no, line in enumerate(content.splitlines(), start=1):
                        if tok_re.search(line):
                            line_lower = line.lower()
                            is_false = bool(re.search(rf"{re.escape(tok.lower())}\s*[:=]\s*(false|0|off|no)\b", line_lower))
                            status = "contradicted" if is_false else "confirmed"
                            matched_item = ConfigEvidence(
                                condition=cond.description,
                                status=status,
                                verifiable=True,
                                file_path=cfg_path,
                                file_url=cfg_url,
                                line_number=line_no,
                                snippet=line.strip()[:200],
                                note=f"Matched configuration key '{tok}' in {cfg_path}.",
                            )
                            break
                    if matched_item:
                        break
                if matched_item:
                    break

        if matched_item is not None:
            cond.status = matched_item.status
            cond.verifiable = True
            cond.evidence = matched_item.note
            evidence.append(matched_item)
        else:
            fallback_file = loaded_configs[0][0] if loaded_configs else None
            fallback_url = loaded_configs[0][1] if loaded_configs else None
            evidence.append(
                ConfigEvidence(
                    condition=cond.description,
                    status="unverified",
                    verifiable=cond.verifiable,
                    file_path=fallback_file,
                    file_url=fallback_url,
                    note="Static repository config inspection did not confirm or refute this condition.",
                )
            )

    for rec in matching_records:
        if rec.environment_marker:
            evidence.append(
                ConfigEvidence(
                    condition=f"Dependency environment marker: {rec.environment_marker}",
                    status="unverified",
                    verifiable=True,
                    file_path=rec.source_file,
                    file_url=rec.source_url,
                    note="Applicability depends on the target Python runtime or OS matching this marker.",
                )
            )

    return evidence
