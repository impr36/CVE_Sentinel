"""Advisory retrieval, cross-referencing (NVD + GHSA + OSV.dev), and provenance tracking."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import re
import time
from typing import Any

import requests

from CVE_Tool.cache import DEFAULT_CACHE_TTL_SECONDS, ResponseCache
from CVE_Tool.env_loader import ensure_env_loaded
from CVE_Tool.models import (
    SUPPORTED_ECOSYSTEMS,
    Advisory,
    AdvisoryCondition,
    AdvisoryInput,
    AdvisoryReference,
    RateLimited,
    ServiceUnavailable,
    VersionRange,
)
from CVE_Tool.validators import normalize_package_name, sanitize_https_url

DEFAULT_TIMEOUT = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

GHSA_API_BASE = "https://api.github.com/advisories"
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_BASE = "https://api.osv.dev/v1/vulns"

# Known CPE (vendor, product) -> (Ecosystem, PackageName) heuristic map
_CPE_PACKAGE_MAP: dict[tuple[str, str], tuple[str, str]] = {
    ("python", "requests"): ("PyPI", "requests"),
    ("psf", "requests"): ("PyPI", "requests"),
    ("python-requests", "requests"): ("PyPI", "requests"),
    ("pyyaml", "pyyaml"): ("PyPI", "PyYAML"),
    ("palletsprojects", "flask"): ("PyPI", "Flask"),
    ("djangoproject", "django"): ("PyPI", "Django"),
    ("urllib3", "urllib3"): ("PyPI", "urllib3"),
    ("pypa", "pip"): ("PyPI", "pip"),
    ("python-pillow", "pillow"): ("PyPI", "Pillow"),
    ("lodash", "lodash"): ("npm", "lodash"),
    ("minimist_project", "minimist"): ("npm", "minimist"),
    ("expressjs", "express"): ("npm", "express"),
    ("axios", "axios"): ("npm", "axios"),
}

_KNOWN_UNSUPPORTED_CPE: dict[tuple[str, str], str] = {
    ("apache", "log4j"): "Maven",
    ("apache", "log4j-core"): "Maven",
    ("oracle", "jdk"): "Java",
    ("openssl", "openssl"): "C/C++",
}

_ECOSYSTEM_DISPLAY_MAP: dict[str, str] = {
    "pip": "PyPI",
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "go": "Go",
    "rust": "crates.io",
    "composer": "Packagist",
}

# Condition pattern -> (kind, verifiable)
_CONDITION_PATTERNS: list[tuple[re.Pattern[str], str, bool]] = [
    (
        re.compile(
            r"([^.]*\bon\s+(?:Windows|Linux|macOS|Unix)\b[^.]*\.)",
            re.IGNORECASE,
        ),
        "platform",
        True,
    ),
    (
        re.compile(
            r"([^.]*\bonly\s+(?:affects?|applies|vulnerable|triggered|exploitable)\b[^.]*\.)",
            re.IGNORECASE,
        ),
        "configuration",
        False,
    ),
    (
        re.compile(
            r"([^.]*\b(?:when|if)\s+(?:running\s+on|configured\s+with|using|enabled|set\s+to)\b[^.]*\.)",
            re.IGNORECASE,
        ),
        "configuration",
        True,
    ),
    (
        re.compile(
            r"([^.]*\brequires?\s+(?:config|configuration|setting|feature|flag)\b[^.]*\.)",
            re.IGNORECASE,
        ),
        "feature",
        True,
    ),
]

_SYMBOL_HINT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,}(?:\.[A-Za-z_][A-Za-z0-9_]+)+)\b")
_FUNC_CALL_RE = re.compile(r"\b([a-z][a-zA-Z0-9_]{2,})\(\)")


def _parse_reset_details(
    reset_header: str | None,
    retry_after_header: str | None = None,
) -> tuple[str | None, str | None, int | None, int | None]:
    """Return (reset_utc, reset_local, reset_epoch, retry_after_secs)."""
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


def _extract_conditions(text: str) -> list[AdvisoryCondition]:
    """Extract platform, configuration, or feature conditions with verifiable flag."""
    if not text:
        return []
    found: list[AdvisoryCondition] = []
    seen: set[str] = set()
    for pattern, default_kind, default_verifiable in _CONDITION_PATTERNS:
        for match in pattern.finditer(text):
            clause = " ".join(match.group(1).strip().split())
            lowered = clause.lower()
            if lowered in seen:
                continue
            seen.add(lowered)
            has_platform = any(os_name in lowered for os_name in ("windows", "linux", "macos", "unix"))
            has_config_word = any(
                kw in lowered
                for kw in ("debug", "flag", "setting", "config", "env", "enabled", "disabled", "feature", "windows", "linux", "macos", "dockerfile")
            )
            kind = "platform" if has_platform else default_kind
            verifiable = bool(has_platform or has_config_word or default_verifiable)
            found.append(
                AdvisoryCondition(
                    description=clause,
                    kind=kind,
                    verifiable=verifiable,
                    status="unverified",
                )
            )
    return found


def _extract_symbols_from_text(text: str, package_name: str | None) -> list[str]:
    """Extract dotted module/method names or function calls mentioned in advisory prose."""
    if not text:
        return []
    symbols: list[str] = []
    pkg_lower = (package_name or "").lower()
    for match in _SYMBOL_HINT_RE.finditer(text):
        sym = match.group(1)
        # Skip domain-like URLs or version numbers
        if any(sym.lower().endswith(tld) for tld in (".com", ".org", ".io", ".gov", ".net", ".py", ".js")):
            continue
        if sym[0].isdigit():
            continue
        if pkg_lower and sym.lower().startswith(pkg_lower + "."):
            leaf = sym.split(".")[-1]
            if leaf not in symbols:
                symbols.append(leaf)
        if sym not in symbols:
            symbols.append(sym)
    for match in _FUNC_CALL_RE.finditer(text):
        fn = match.group(1)
        if fn not in symbols:
            symbols.append(fn)
    return symbols[:10]


def _parse_ghsa_range_str(raw_range: str, ecosystem: str) -> VersionRange:
    constraints: list[tuple[str, str]] = []
    for part in raw_range.split(","):
        tok = part.strip()
        m = re.match(r"^(>=|<=|=|>|<)\s*(.+)$", tok)
        if m:
            op = "==" if m.group(1) == "=" else m.group(1)
            constraints.append((op, m.group(2).strip()))
    return VersionRange(ecosystem=ecosystem, raw_range=raw_range, constraints=constraints)


class AdvisoryService:
    """Fetches, cross-references (GHSA + NVD + OSV.dev), and caches advisory records."""

    def __init__(self, timeout: int = DEFAULT_TIMEOUT, cache: ResponseCache | None = None) -> None:
        ensure_env_loaded()
        self.timeout = timeout
        if cache is not None:
            self._cache = cache
        else:
            persist = not bool(os.environ.get("PYTEST_CURRENT_TEST"))
            self._cache = ResponseCache(ttl_seconds=DEFAULT_CACHE_TTL_SECONDS, persist_to_disk=persist)

    def _github_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CVE-Sentinel/1.0",
        }
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _nvd_headers(self) -> dict[str, str]:
        headers = {"User-Agent": "CVE-Sentinel/1.0"}
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        return headers

    def _safe_get_json(
        self,
        url: str,
        headers: dict[str, str],
        service_name: str,
    ) -> tuple[int, Any, str | None]:
        cached = self._cache.get(url)
        if cached is not None and self._cache.is_fresh(cached):
            return cached.status_code, cached.payload, None

        req_headers = dict(headers)
        if cached is not None and cached.etag:
            req_headers["If-None-Match"] = cached.etag

        try:
            resp = requests.get(url, headers=req_headers, timeout=self.timeout)
        except requests.Timeout as exc:
            raise ServiceUnavailable(f"{service_name} API request timed out.") from exc
        except requests.RequestException as exc:
            raise ServiceUnavailable(f"{service_name} API request failed: {exc}") from exc

        if resp.status_code == 304 and cached is not None:
            refreshed = self._cache.refresh_ttl(url, new_etag=resp.headers.get("ETag") or cached.etag)
            if refreshed is not None:
                return refreshed.status_code, refreshed.payload, None

        remaining = resp.headers.get("X-RateLimit-Remaining")
        if resp.status_code in {403, 429} and (remaining == "0" or resp.status_code == 429):
            reset_utc, reset_local, reset_epoch, retry_after = _parse_reset_details(
                resp.headers.get("X-RateLimit-Reset"),
                resp.headers.get("Retry-After"),
            )
            reset_note = f" Resets at {reset_utc}." if reset_utc else ""
            token_hint = (
                " Set GITHUB_TOKEN to raise the limit."
                if service_name == "GitHub Advisory"
                else " Set NVD_API_KEY for a higher limit."
            )
            raise RateLimited(
                f"{service_name} API rate limit exceeded.{reset_note}{token_hint}",
                service=service_name,
                reset_at=reset_utc,
                reset_local=reset_local,
                reset_epoch=reset_epoch,
                retry_after=retry_after,
            )

        if resp.status_code == 404:
            self._cache.put(url, None, status_code=404, etag=resp.headers.get("ETag"))
            return 404, None, None

        if resp.status_code >= 500:
            raise ServiceUnavailable(f"{service_name} service returned HTTP {resp.status_code}.")

        if resp.status_code != 200:
            return resp.status_code, None, f"{service_name} returned HTTP {resp.status_code}."

        content_len = resp.headers.get("Content-Length")
        if content_len and content_len.isdigit() and int(content_len) > MAX_RESPONSE_BYTES:
            return resp.status_code, None, f"{service_name} response exceeded size limit."

        if len(resp.content or b"") > MAX_RESPONSE_BYTES:
            return resp.status_code, None, f"{service_name} response exceeded size limit."

        try:
            parsed = resp.json()
        except ValueError:
            return 200, None, f"Could not parse advisory JSON response from {service_name}."

        self._cache.put(url, parsed, status_code=200, etag=resp.headers.get("ETag"))
        return 200, parsed, None

    def _fetch_osv_data(self, advisory_id: str) -> dict[str, Any] | None:
        """Query OSV.dev for structured package ranges, aliases, and affected symbols."""
        url = f"{OSV_API_BASE}/{advisory_id}"
        try:
            status, payload, parse_err = self._safe_get_json(
                url, {"User-Agent": "CVE-Sentinel/1.0"}, "OSV.dev"
            )
        except (ServiceUnavailable, RateLimited):
            return None
        if status == 200 and not parse_err and isinstance(payload, dict):
            return payload
        return None

    def fetch_advisory(self, advisory_input: AdvisoryInput) -> Advisory:
        """Retrieve, cross-reference, and normalize advisory details."""
        if advisory_input.source_type == "ghsa":
            url = f"{GHSA_API_BASE}/{advisory_input.advisory_id}"
            status, payload, parse_err = self._safe_get_json(
                url, self._github_headers(), "GitHub Advisory"
            )
            if parse_err:
                return Advisory(
                    ghsa_id=advisory_input.advisory_id,
                    source="GitHub Advisory Database",
                    source_url=advisory_input.url,
                    raw_error=parse_err,
                )
            if status == 404 or not isinstance(payload, dict):
                return Advisory(
                    ghsa_id=advisory_input.advisory_id,
                    source="GitHub Advisory Database",
                    source_url=advisory_input.url,
                    raw_error=f"Advisory not found: {advisory_input.advisory_id}.",
                )
            adv = self._parse_ghsa_record(payload, advisory_input.url)
            return adv

        # NVD CVE URL: query GHSA, NVD API 2.0, and OSV.dev, then merge with explicit provenance
        cve_id = advisory_input.advisory_id
        ghsa_url = f"{GHSA_API_BASE}?cve_id={cve_id}"
        ghsa_status, ghsa_payload, ghsa_parse_err = self._safe_get_json(
            ghsa_url, self._github_headers(), "GitHub Advisory"
        )

        ghsa_adv: Advisory | None = None
        if ghsa_status == 200 and isinstance(ghsa_payload, list) and ghsa_payload:
            chosen = ghsa_payload[0]
            for item in ghsa_payload:
                if not isinstance(item, dict):
                    continue
                vulns = item.get("vulnerabilities") or []
                for v in vulns:
                    eco = ((v.get("package") or {}).get("ecosystem") or "").lower()
                    if eco in {"pip", "pypi", "npm"}:
                        chosen = item
                        break
            if isinstance(chosen, dict):
                ghsa_adv = self._parse_ghsa_record(chosen, advisory_input.url)
                # If GHSA already mapped an authoritative package, check if NVD/OSV enrich it
                if ghsa_adv.ecosystem and ghsa_adv.ecosystem not in SUPPORTED_ECOSYSTEMS:
                    return ghsa_adv

        nvd_url = f"{NVD_API_BASE}?cveId={cve_id}"
        nvd_status, nvd_payload, nvd_parse_err = self._safe_get_json(
            nvd_url, self._nvd_headers(), "NVD"
        )
        if nvd_parse_err and ghsa_adv is None:
            return Advisory(
                cve_id=cve_id,
                source="NVD",
                source_url=advisory_input.url,
                raw_error=nvd_parse_err,
            )

        nvd_adv: Advisory | None = None
        if nvd_status == 200 and isinstance(nvd_payload, dict):
            vulns = nvd_payload.get("vulnerabilities")
            if isinstance(vulns, list) and vulns:
                nvd_adv = self._parse_nvd_record(vulns[0], cve_id, advisory_input.url)

        osv_payload = self._fetch_osv_data(cve_id)
        osv_adv = self._parse_osv_record(osv_payload, cve_id, advisory_input.url) if osv_payload else None

        if ghsa_adv is None and nvd_adv is None and osv_adv is None:
            if ghsa_parse_err:
                err_msg = ghsa_parse_err
            elif nvd_status == 404:
                err_msg = f"Advisory not found: {cve_id} (HTTP 404 from GHSA and NVD)."
            else:
                err_msg = f"Advisory not found: {cve_id} has no NVD, GHSA, or OSV records."
            return Advisory(
                cve_id=cve_id,
                source="NVD / GHSA / OSV.dev",
                source_url=advisory_input.url,
                raw_error=err_msg,
            )

        return self._merge_advisories(cve_id, advisory_input.url, nvd_adv, ghsa_adv, osv_adv)

    def _merge_advisories(
        self,
        cve_id: str,
        input_url: str,
        nvd: Advisory | None,
        ghsa: Advisory | None,
        osv: Advisory | None,
    ) -> Advisory:
        """Merge NVD (authoritative CVE metadata), GHSA, and OSV (authoritative package ranges)."""
        primary_pkg_source = ghsa if (ghsa and ghsa.package_name) else (osv if (osv and osv.package_name) else nvd)
        meta_source = nvd or ghsa or osv
        assert primary_pkg_source is not None and meta_source is not None

        provenance: dict[str, str] = {}
        provenance["cve_id"] = "NVD API 2.0" if nvd else meta_source.source
        provenance["description"] = "NVD API 2.0" if (nvd and nvd.description) else meta_source.source
        provenance["cvss"] = (
            "NVD API 2.0"
            if (nvd and nvd.cvss_score is not None)
            else (ghsa.source if (ghsa and ghsa.cvss_score is not None) else "Unavailable")
        )
        provenance["published_date"] = "NVD API 2.0" if (nvd and nvd.published_date) else (meta_source.source if meta_source.published_date else "Unavailable")
        provenance["cwe"] = "NVD API 2.0" if (nvd and nvd.cwes) else "Unavailable"

        if ghsa and ghsa.package_name:
            pkg_prov = "GitHub Advisory Database"
        elif osv and osv.package_name:
            pkg_prov = "OSV.dev"
        elif nvd and nvd.package_name:
            pkg_prov = "NVD CPE Heuristic"
        else:
            pkg_prov = "Unmapped"

        provenance["package"] = pkg_prov
        provenance["affected_ranges"] = (
            "GitHub Advisory Database"
            if (ghsa and ghsa.affected_ranges)
            else ("OSV.dev" if (osv and osv.affected_ranges) else ("NVD CPE" if (nvd and nvd.affected_ranges) else "Unavailable"))
        )
        provenance["fixed_versions"] = (
            "GitHub Advisory Database"
            if (ghsa and ghsa.fixed_versions)
            else ("OSV.dev" if (osv and osv.fixed_versions) else ("NVD CPE" if (nvd and nvd.fixed_versions) else "Unavailable"))
        )
        provenance["affected_symbols"] = "OSV.dev" if (osv and osv.affected_symbols) else "Advisory description heuristic"

        aliases: list[str] = []
        for src in (ghsa, osv, nvd):
            if not src:
                continue
            for al in ([src.ghsa_id] if src.ghsa_id else []) + src.aliases:
                if al and al != cve_id and al not in aliases:
                    aliases.append(al)

        cwes = list(nvd.cwes) if (nvd and nvd.cwes) else []
        for src in (ghsa, osv):
            if src:
                for cwe in src.cwes:
                    if cwe not in cwes:
                        cwes.append(cwe)

        symbols: list[str] = []
        for src in (osv, ghsa, nvd):
            if src:
                for sym in src.affected_symbols:
                    if sym not in symbols:
                        symbols.append(sym)

        tagged_refs: list[AdvisoryReference] = []
        seen_urls: set[str] = set()
        for src in (nvd, ghsa, osv):
            if not src:
                continue
            for tref in src.tagged_references:
                if tref.url not in seen_urls:
                    seen_urls.add(tref.url)
                    tagged_refs.append(tref)

        refs = [t.url for t in tagged_refs]
        description = (nvd.description if (nvd and nvd.description) else None) or (ghsa.description if ghsa else "") or (osv.description if osv else "")
        conditions = _extract_conditions(f"{(ghsa.title if ghsa else '')}. {description}")

        sources_used = [s for s in [
            "NVD API 2.0" if nvd else None,
            "GitHub Advisory Database" if ghsa else None,
            "OSV.dev" if osv else None,
        ] if s]

        pkg_name = primary_pkg_source.package_name
        eco = primary_pkg_source.ecosystem
        affected_ranges = (
            (ghsa.affected_ranges if (ghsa and ghsa.affected_ranges) else None)
            or (osv.affected_ranges if (osv and osv.affected_ranges) else None)
            or (nvd.affected_ranges if nvd else [])
        )
        fixed_versions = (
            (ghsa.fixed_versions if (ghsa and ghsa.fixed_versions) else None)
            or (osv.fixed_versions if (osv and osv.fixed_versions) else None)
            or (nvd.fixed_versions if nvd else [])
        )

        return Advisory(
            cve_id=cve_id,
            ghsa_id=ghsa.ghsa_id if ghsa else None,
            aliases=aliases,
            title=(ghsa.title if (ghsa and ghsa.title) else None) or (osv.title if (osv and osv.title) else None) or cve_id,
            description=description,
            published_date=(nvd.published_date if nvd else None) or (ghsa.published_date if ghsa else None) or (osv.published_date if osv else None),
            package_name=pkg_name,
            normalized_package_name=(
                normalize_package_name(pkg_name, eco) if (pkg_name and eco in SUPPORTED_ECOSYSTEMS) else None
            ),
            ecosystem=eco,
            affected_ranges=affected_ranges,
            fixed_versions=fixed_versions,
            severity=(nvd.severity if (nvd and nvd.severity) else None) or (ghsa.severity if ghsa else None),
            cvss_score=(nvd.cvss_score if (nvd and nvd.cvss_score is not None) else (ghsa.cvss_score if ghsa else None)),
            cvss_vector=(nvd.cvss_vector if (nvd and nvd.cvss_vector) else (ghsa.cvss_vector if ghsa else None)),
            cvss_version=(nvd.cvss_version if (nvd and nvd.cvss_version) else (ghsa.cvss_version if ghsa else None)),
            cwes=cwes,
            affected_symbols=symbols,
            conditions=conditions,
            references=refs,
            tagged_references=tagged_refs,
            source=" + ".join(sources_used),
            source_url=input_url,
            mapping_method=primary_pkg_source.mapping_method,
            provenance=provenance,
        )

    def _parse_ghsa_record(self, data: dict[str, Any], input_url: str) -> Advisory:
        cve_id = data.get("cve_id")
        ghsa_id = data.get("ghsa_id")
        title = str(data.get("summary") or "").strip()
        description = str(data.get("description") or "").strip()
        published = str(data.get("published_at") or "").strip() or None

        cvss = data.get("cvss") if isinstance(data.get("cvss"), dict) else {}
        cvss_score = cvss.get("score")
        cvss_vector = cvss.get("vector_string")
        cvss_version = "3.1" if (isinstance(cvss_vector, str) and "CVSS:3.1" in cvss_vector) else (
            "3.0" if (isinstance(cvss_vector, str) and "CVSS:3.0" in cvss_vector) else None
        )
        severity = str(data.get("severity") or "").upper() or None

        cwes: list[str] = []
        for cwe in data.get("cwes") or []:
            if isinstance(cwe, dict) and cwe.get("cwe_id"):
                cwes.append(str(cwe["cwe_id"]))

        tagged_refs: list[AdvisoryReference] = []
        seen_urls: set[str] = set()
        if isinstance(data.get("html_url"), str):
            safe_html = sanitize_https_url(data["html_url"])
            if safe_html:
                seen_urls.add(safe_html)
                tagged_refs.append(AdvisoryReference(url=safe_html, tags=["Advisory"]))

        for raw_ref in data.get("references") or []:
            ref_url = raw_ref if isinstance(raw_ref, str) else (raw_ref.get("url") if isinstance(raw_ref, dict) else None)
            if isinstance(ref_url, str):
                safe = sanitize_https_url(ref_url)
                if safe and safe not in seen_urls:
                    seen_urls.add(safe)
                    tags = ["Patch"] if ("/commit/" in safe or "/pull/" in safe) else ["Reference"]
                    tagged_refs.append(AdvisoryReference(url=safe, tags=tags))

        vulns = data.get("vulnerabilities") or []
        selected_pkg: str | None = None
        selected_eco: str | None = None
        ranges: list[VersionRange] = []
        fixed_versions: list[str] = []

        supported_entries = [
            v
            for v in vulns
            if isinstance(v, dict)
            and (((v.get("package") or {}).get("ecosystem") or "").lower() in {"pip", "pypi", "npm"})
        ]
        entries_to_use = supported_entries if supported_entries else [v for v in vulns if isinstance(v, dict)]

        for entry in entries_to_use:
            pkg_info = entry.get("package") or {}
            raw_eco = str(pkg_info.get("ecosystem") or "").strip()
            eco_display = _ECOSYSTEM_DISPLAY_MAP.get(raw_eco.lower(), raw_eco or None)
            pkg_name = str(pkg_info.get("name") or "").strip() or None

            if selected_pkg is None and pkg_name:
                selected_pkg = pkg_name
                selected_eco = eco_display
            elif pkg_name and selected_pkg and normalize_package_name(pkg_name, eco_display) != normalize_package_name(selected_pkg, selected_eco):
                continue

            raw_range = str(entry.get("vulnerable_version_range") or "").strip()
            if raw_range and eco_display:
                ranges.append(_parse_ghsa_range_str(raw_range, eco_display))

            patched = entry.get("first_patched_version")
            if isinstance(patched, dict):
                patched = patched.get("identifier")
            if isinstance(patched, str) and patched.strip():
                if patched.strip() not in fixed_versions:
                    fixed_versions.append(patched.strip())

        conditions = _extract_conditions(f"{title}. {description}")
        symbols = _extract_symbols_from_text(description, selected_pkg)
        mapping_method = "authoritative" if selected_pkg else "unmapped"
        aliases = [cve_id] if cve_id else []

        return Advisory(
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            aliases=aliases,
            title=title or (cve_id or ghsa_id or "Security Advisory"),
            description=description,
            published_date=published,
            package_name=selected_pkg,
            normalized_package_name=(
                normalize_package_name(selected_pkg, selected_eco) if selected_pkg else None
            ),
            ecosystem=selected_eco,
            affected_ranges=ranges,
            fixed_versions=fixed_versions,
            severity=severity,
            cvss_score=float(cvss_score) if isinstance(cvss_score, (int, float)) else None,
            cvss_vector=str(cvss_vector) if cvss_vector else None,
            cvss_version=cvss_version,
            cwes=cwes,
            affected_symbols=symbols,
            conditions=conditions,
            references=[t.url for t in tagged_refs],
            tagged_references=tagged_refs,
            source="GitHub Advisory Database",
            source_url=sanitize_https_url(str(data.get("html_url") or "")) or input_url,
            mapping_method=mapping_method,
            provenance={
                "cve_id": "GitHub Advisory Database",
                "description": "GitHub Advisory Database",
                "package": "GitHub Advisory Database",
                "affected_ranges": "GitHub Advisory Database",
                "fixed_versions": "GitHub Advisory Database",
                "cvss": "GitHub Advisory Database",
            },
        )

    def _parse_osv_record(self, data: dict[str, Any], cve_id: str, input_url: str) -> Advisory | None:
        if not isinstance(data, dict):
            return None
        aliases = [str(a) for a in (data.get("aliases") or []) if isinstance(a, str)]
        summary = str(data.get("summary") or "").strip()
        details = str(data.get("details") or "").strip()
        published = str(data.get("published") or "").strip() or None

        selected_pkg: str | None = None
        selected_eco: str | None = None
        ranges: list[VersionRange] = []
        fixed_versions: list[str] = []
        symbols: list[str] = []

        for aff in data.get("affected") or []:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package") or {}
            raw_eco = str(pkg.get("ecosystem") or "").strip()
            eco_display = _ECOSYSTEM_DISPLAY_MAP.get(raw_eco.lower(), raw_eco or None)
            pkg_name = str(pkg.get("name") or "").strip() or None
            if selected_pkg is None and pkg_name:
                selected_pkg = pkg_name
                selected_eco = eco_display
            elif pkg_name and selected_pkg and normalize_package_name(pkg_name, eco_display) != normalize_package_name(selected_pkg, selected_eco):
                continue

            for rng in aff.get("ranges") or []:
                if not isinstance(rng, dict) or rng.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                    continue
                introduced: str | None = None
                fixed: str | None = None
                last_affected: str | None = None
                for ev in rng.get("events") or []:
                    if not isinstance(ev, dict):
                        continue
                    if "introduced" in ev:
                        introduced = str(ev["introduced"])
                    if "fixed" in ev:
                        fixed = str(ev["fixed"])
                        if fixed not in fixed_versions:
                            fixed_versions.append(fixed)
                    if "last_affected" in ev:
                        last_affected = str(ev["last_affected"])

                parts: list[str] = []
                constraints: list[tuple[str, str]] = []
                if introduced and introduced != "0":
                    parts.append(f">= {introduced}")
                    constraints.append((">=", introduced))
                if fixed:
                    parts.append(f"< {fixed}")
                    constraints.append(("<", fixed))
                elif last_affected:
                    parts.append(f"<= {last_affected}")
                    constraints.append(("<=", last_affected))

                if eco_display and (parts or introduced == "0"):
                    ranges.append(
                        VersionRange(
                            ecosystem=eco_display,
                            raw_range=", ".join(parts) if parts else ">= 0",
                            introduced=introduced,
                            fixed=fixed,
                            last_affected=last_affected,
                            constraints=constraints,
                        )
                    )

            eco_spec = aff.get("ecosystem_specific") or {}
            for imp in eco_spec.get("imports") or []:
                if isinstance(imp, dict):
                    path = imp.get("path")
                    if isinstance(path, str) and path not in symbols:
                        symbols.append(path)
                    for fn in imp.get("symbols") or []:
                        if isinstance(fn, str) and fn not in symbols:
                            symbols.append(fn)

        for sym in _extract_symbols_from_text(details, selected_pkg):
            if sym not in symbols:
                symbols.append(sym)

        tagged_refs: list[AdvisoryReference] = []
        for ref in data.get("references") or []:
            if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                safe = sanitize_https_url(ref["url"])
                if safe:
                    ref_type = str(ref.get("type") or "Reference").title()
                    tagged_refs.append(AdvisoryReference(url=safe, tags=[ref_type]))

        return Advisory(
            cve_id=cve_id,
            aliases=aliases,
            title=summary or cve_id,
            description=details,
            published_date=published,
            package_name=selected_pkg,
            normalized_package_name=(
                normalize_package_name(selected_pkg, selected_eco) if selected_pkg else None
            ),
            ecosystem=selected_eco,
            affected_ranges=ranges,
            fixed_versions=fixed_versions,
            affected_symbols=symbols,
            references=[t.url for t in tagged_refs],
            tagged_references=tagged_refs,
            source="OSV.dev",
            source_url=input_url,
            mapping_method="authoritative" if selected_pkg else "unmapped",
        )

    def _parse_nvd_record(self, wrapper: dict[str, Any], cve_id: str, input_url: str) -> Advisory:
        cve = wrapper.get("cve") if isinstance(wrapper.get("cve"), dict) else wrapper
        if not isinstance(cve, dict):
            return Advisory(
                cve_id=cve_id,
                source="NVD",
                source_url=input_url,
                raw_error="Could not parse NVD advisory payload.",
            )

        published = str(cve.get("published") or "").strip() or None
        descriptions = cve.get("descriptions") or []
        description = ""
        for d in descriptions:
            if isinstance(d, dict) and d.get("lang") == "en":
                description = str(d.get("value") or "").strip()
                break
        if not description and descriptions and isinstance(descriptions[0], dict):
            description = str(descriptions[0].get("value") or "").strip()

        severity: str | None = None
        cvss_score: float | None = None
        cvss_vector: str | None = None
        cvss_version: str | None = None
        metrics = cve.get("metrics") or {}
        for key, ver_label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            metric_list = metrics.get(key)
            if isinstance(metric_list, list) and metric_list:
                cvss_data = (metric_list[0] or {}).get("cvssData") or {}
                score = cvss_data.get("baseScore")
                if isinstance(score, (int, float)):
                    cvss_score = float(score)
                cvss_vector = cvss_data.get("vectorString")
                cvss_version = str(cvss_data.get("version") or ver_label)
                severity = cvss_data.get("baseSeverity") or (metric_list[0] or {}).get("baseSeverity")
                break

        cwes: list[str] = []
        for wk in cve.get("weaknesses") or []:
            for desc in (wk or {}).get("description") or []:
                val = str((desc or {}).get("value") or "").strip()
                if val.startswith("CWE-") and val not in cwes:
                    cwes.append(val)

        tagged_refs: list[AdvisoryReference] = []
        seen_urls: set[str] = set()
        for ref in cve.get("references") or []:
            if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                safe = sanitize_https_url(ref["url"])
                if safe and safe not in seen_urls:
                    seen_urls.add(safe)
                    raw_tags = [str(t) for t in (ref.get("tags") or []) if isinstance(t, str)]
                    tagged_refs.append(AdvisoryReference(url=safe, tags=raw_tags or ["Reference"]))

        pkg_name: str | None = None
        ecosystem: str | None = None
        mapping_method = "unmapped"
        ranges: list[VersionRange] = []
        fixed_versions: list[str] = []

        for config in cve.get("configurations") or []:
            for node in (config or {}).get("nodes") or []:
                for match in (node or {}).get("cpeMatch") or []:
                    if not isinstance(match, dict) or not match.get("vulnerable", True):
                        continue
                    criteria = str(match.get("criteria") or "")
                    parts = criteria.split(":")
                    if len(parts) < 5:
                        continue
                    vendor = parts[3].lower()
                    product = parts[4].lower()

                    if (vendor, product) in _KNOWN_UNSUPPORTED_CPE:
                        ecosystem = _KNOWN_UNSUPPORTED_CPE[(vendor, product)]
                        pkg_name = f"{vendor}:{product}"
                        mapping_method = "authoritative"
                    elif (vendor, product) in _CPE_PACKAGE_MAP:
                        ecosystem, pkg_name = _CPE_PACKAGE_MAP[(vendor, product)]
                        mapping_method = "heuristic_cpe"
                    elif vendor in {"python", "pypi", "psf"} and product not in {"python", "*"}:
                        ecosystem = "PyPI"
                        pkg_name = product
                        mapping_method = "heuristic_cpe"
                    elif vendor in {"nodejs", "npm"} and product not in {"node.js", "nodejs", "*"}:
                        ecosystem = "npm"
                        pkg_name = product
                        mapping_method = "heuristic_cpe"
                    elif pkg_name is None and product not in {"*", "-"}:
                        pkg_name = f"{vendor}:{product}"

                    constraints: list[tuple[str, str]] = []
                    raw_parts: list[str] = []
                    if match.get("versionStartIncluding"):
                        v = str(match["versionStartIncluding"])
                        constraints.append((">=", v))
                        raw_parts.append(f">= {v}")
                    if match.get("versionStartExcluding"):
                        v = str(match["versionStartExcluding"])
                        constraints.append((">", v))
                        raw_parts.append(f"> {v}")
                    if match.get("versionEndExcluding"):
                        v = str(match["versionEndExcluding"])
                        constraints.append(("<", v))
                        raw_parts.append(f"< {v}")
                        if v not in fixed_versions:
                            fixed_versions.append(v)
                    if match.get("versionEndIncluding"):
                        v = str(match["versionEndIncluding"])
                        constraints.append(("<=", v))
                        raw_parts.append(f"<= {v}")
                    if not constraints and len(parts) > 5 and parts[5] not in {"*", "-", ""}:
                        constraints.append(("==", parts[5]))
                        raw_parts.append(f"== {parts[5]}")

                    if constraints and ecosystem:
                        ranges.append(
                            VersionRange(
                                ecosystem=ecosystem,
                                raw_range=", ".join(raw_parts),
                                constraints=constraints,
                            )
                        )

        conditions = _extract_conditions(description)
        symbols = _extract_symbols_from_text(description, pkg_name)
        return Advisory(
            cve_id=cve_id,
            title=cve_id,
            description=description,
            published_date=published,
            package_name=pkg_name,
            normalized_package_name=(
                normalize_package_name(pkg_name, ecosystem)
                if pkg_name and ecosystem in SUPPORTED_ECOSYSTEMS
                else None
            ),
            ecosystem=ecosystem,
            affected_ranges=ranges,
            fixed_versions=fixed_versions,
            severity=str(severity).upper() if severity else None,
            cvss_score=cvss_score,
            cvss_vector=str(cvss_vector) if cvss_vector else None,
            cvss_version=cvss_version,
            cwes=cwes,
            affected_symbols=symbols,
            conditions=conditions,
            references=[t.url for t in tagged_refs],
            tagged_references=tagged_refs,
            source="NVD",
            source_url=input_url,
            mapping_method=mapping_method,
            provenance={
                "cve_id": "NVD API 2.0",
                "description": "NVD API 2.0",
                "published_date": "NVD API 2.0",
                "cvss": "NVD API 2.0",
                "cwe": "NVD API 2.0",
                "package": "NVD CPE Heuristic" if mapping_method == "heuristic_cpe" else "NVD CPE",
                "affected_ranges": "NVD CPE",
                "fixed_versions": "NVD CPE",
            },
        )
