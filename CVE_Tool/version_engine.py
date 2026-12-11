"""Ecosystem-appropriate version comparison and range overlap engine.

Supports:
- PyPI (PEP 440 via packaging.version.Version, plus Poetry ^ and ~ syntax)
- npm (semver, including 0.x caret rules, tilde, x-ranges, hyphen ranges, and || unions)

Outputs exact R8 comparison codes:
- exact-in-range
- exact-outside-range
- constraint-overlaps
- constraint-disjoint
- fixed-guaranteed
- unparsable
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable

from packaging.version import InvalidVersion, Version as Pep440Version

from CVE_Tool.models import (
    CMP_CONSTRAINT_DISJOINT,
    CMP_CONSTRAINT_OVERLAPS,
    CMP_EXACT_IN_RANGE,
    CMP_EXACT_OUTSIDE_RANGE,
    CMP_FIXED_GUARANTEED,
    CMP_UNPARSABLE,
    VersionRange,
)

try:
    from semantic_version import Version as SemVerVersion
except ModuleNotFoundError:  # pragma: no cover
    SemVerVersion = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ComparableVersion:
    """Wrapper giving uniform comparison across PEP 440 and npm semver."""

    raw: str
    parsed: object

    def __lt__(self, other: ComparableVersion) -> bool:
        return self.parsed < other.parsed  # type: ignore[operator]

    def __le__(self, other: ComparableVersion) -> bool:
        return self.parsed <= other.parsed  # type: ignore[operator]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ComparableVersion):
            return False
        return self.parsed == other.parsed

    def __gt__(self, other: ComparableVersion) -> bool:
        return self.parsed > other.parsed  # type: ignore[operator]

    def __ge__(self, other: ComparableVersion) -> bool:
        return self.parsed >= other.parsed  # type: ignore[operator]


@dataclass(frozen=True)
class Interval:
    """Continuous version interval [low, high] with optional exclusions."""

    low: ComparableVersion | None = None
    low_inc: bool = True
    high: ComparableVersion | None = None
    high_inc: bool = True
    excluded: tuple[ComparableVersion, ...] = ()

    def contains(self, version: ComparableVersion) -> bool:
        if self.low is not None:
            if self.low_inc and version < self.low:
                return False
            if not self.low_inc and version <= self.low:
                return False
        if self.high is not None:
            if self.high_inc and version > self.high:
                return False
            if not self.high_inc and version >= self.high:
                return False
        return all(version != ex for ex in self.excluded)

    def intersects(self, other: Interval) -> bool:
        if self.low is None:
            low, low_inc = other.low, other.low_inc
        elif other.low is None:
            low, low_inc = self.low, self.low_inc
        elif self.low > other.low:
            low, low_inc = self.low, self.low_inc
        elif other.low > self.low:
            low, low_inc = other.low, other.low_inc
        else:
            low, low_inc = self.low, (self.low_inc and other.low_inc)

        if self.high is None:
            high, high_inc = other.high, other.high_inc
        elif other.high is None:
            high, high_inc = self.high, self.high_inc
        elif self.high < other.high:
            high, high_inc = self.high, self.high_inc
        elif other.high < self.high:
            high, high_inc = other.high, other.high_inc
        else:
            high, high_inc = self.high, (self.high_inc and other.high_inc)

        if low is not None and high is not None:
            if low > high:
                return False
            if low == high:
                if not (low_inc and high_inc):
                    return False
                all_excluded = self.excluded + other.excluded
                if any(low == ex for ex in all_excluded):
                    return False

        return True


@dataclass(frozen=True)
class VersionCheckResult:
    """Result of checking a single exact version against affected & fixed ranges."""

    is_affected: bool | None  # True, False, or None if unparsable
    comparison_code: str = CMP_UNPARSABLE
    matched_range: str | None = None
    explanation: str = ""


@dataclass(frozen=True)
class ConstraintCheckResult:
    """Result of checking a declared constraint against affected & fixed ranges."""

    status: str  # "overlaps", "excludes_all", "unknown"
    comparison_code: str = CMP_UNPARSABLE
    expanded_constraint: str = ""
    explanation: str = ""


_SEMVER_CORE_RE = re.compile(
    r"^v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMP_TOKEN_RE = re.compile(r"^(>=|<=|===|==|~=|!=|>|<|\^|~)\s*(.+)$")


def _parse_pep440(version_str: str) -> ComparableVersion | None:
    cleaned = version_str.strip().lstrip("vV")
    try:
        return ComparableVersion(raw=version_str.strip(), parsed=Pep440Version(cleaned))
    except InvalidVersion:
        return None


def _parse_npm_semver(version_str: str) -> ComparableVersion | None:
    cleaned = version_str.strip()
    if cleaned.startswith(("v", "V")):
        cleaned = cleaned[1:]
    match = _SEMVER_CORE_RE.match(cleaned)
    if not match:
        return None
    major_s, minor_s, patch_s, pre_s = match.groups()
    if minor_s in {"x", "*"} or patch_s in {"x", "*"}:
        return None
    major = int(major_s)
    minor = int(minor_s) if minor_s is not None else 0
    patch = int(patch_s) if patch_s is not None else 0
    normalized = f"{major}.{minor}.{patch}" + (f"-{pre_s}" if pre_s else "")

    if SemVerVersion is not None:
        try:
            return ComparableVersion(raw=version_str.strip(), parsed=SemVerVersion(normalized))
        except ValueError:
            pass

    pre_key = (0, pre_s) if pre_s else (1, "")
    return ComparableVersion(raw=version_str.strip(), parsed=(major, minor, patch, pre_key))


def parse_version(version_str: str, ecosystem: str) -> ComparableVersion | None:
    """Parse an exact version string according to the target ecosystem."""
    eco = (ecosystem or "").strip().lower()
    if eco in {"pypi", "pip", "python"}:
        return _parse_pep440(version_str)
    if eco in {"npm", "node", "nodejs"}:
        return _parse_npm_semver(version_str)
    return None


def _expand_caret(ver_str: str, ecosystem: str) -> tuple[str, str] | None:
    """Expand ^X.Y.Z into (>=X.Y.Z, <upper) following npm / Poetry rules."""
    cleaned = ver_str.strip().lstrip("vV")
    parts_raw = cleaned.split("-")[0].split("+")[0].split(".")
    try:
        nums = [int(p) for p in parts_raw if p != ""]
    except ValueError:
        return None
    if not nums:
        return None

    while len(nums) < 3:
        nums.append(0)
    major, minor, patch = nums[0], nums[1], nums[2]

    if major > 0:
        upper = f"{major + 1}.0.0"
    elif minor > 0:
        upper = f"0.{minor + 1}.0"
    else:
        if len(parts_raw) >= 3:
            upper = f"0.0.{patch + 1}"
        elif len(parts_raw) == 2:
            upper = "0.1.0"
        else:
            upper = "1.0.0"

    low_str = cleaned if ecosystem == "PyPI" else f"{major}.{minor}.{patch}" + (
        f"-{cleaned.split('-', 1)[1]}" if "-" in cleaned else ""
    )
    return low_str, upper


def _expand_tilde(ver_str: str, ecosystem: str) -> tuple[str, str] | None:
    """Expand ~X.Y.Z or ~=X.Y.Z into (>=X.Y.Z, <upper)."""
    cleaned = ver_str.strip().lstrip("vV")
    parts_raw = cleaned.split("-")[0].split("+")[0].split(".")
    try:
        nums = [int(p) for p in parts_raw if p != ""]
    except ValueError:
        return None
    if not nums:
        return None

    if len(nums) == 1:
        upper = f"{nums[0] + 1}.0.0"
    else:
        upper = f"{nums[0]}.{nums[1] + 1}.0"

    if ecosystem == "npm":
        padded = nums + [0] * max(0, 3 - len(nums))
        low_str = f"{padded[0]}.{padded[1]}.{padded[2]}" + (
            f"-{cleaned.split('-', 1)[1]}" if "-" in cleaned else ""
        )
    else:
        low_str = cleaned
    return low_str, upper


def _expand_wildcard(ver_str: str, ecosystem: str) -> tuple[str | None, str | None] | None:
    """Expand 1.2.x / 1.2.* / * into lower and upper bounds."""
    cleaned = ver_str.strip().lstrip("vV")
    if cleaned in {"*", "x", "X"}:
        return None, None
    parts = cleaned.split(".")
    if not any(p in {"x", "X", "*"} for p in parts):
        return None

    concrete: list[int] = []
    for p in parts:
        if p in {"x", "X", "*"}:
            break
        try:
            concrete.append(int(p))
        except ValueError:
            return None

    if not concrete:
        return None, None
    if len(concrete) == 1:
        return f"{concrete[0]}.0.0", f"{concrete[0] + 1}.0.0"
    return f"{concrete[0]}.{concrete[1]}.0", f"{concrete[0]}.{concrete[1] + 1}.0"


def _intersect_intervals(a: Interval, b: Interval) -> Interval:
    if a.low is None:
        low, low_inc = b.low, b.low_inc
    elif b.low is None:
        low, low_inc = a.low, a.low_inc
    elif a.low > b.low:
        low, low_inc = a.low, a.low_inc
    elif b.low > a.low:
        low, low_inc = b.low, b.low_inc
    else:
        low, low_inc = a.low, (a.low_inc and b.low_inc)

    if a.high is None:
        high, high_inc = b.high, b.high_inc
    elif b.high is None:
        high, high_inc = a.high, a.high_inc
    elif a.high < b.high:
        high, high_inc = a.high, a.high_inc
    elif b.high < a.high:
        high, high_inc = b.high, b.high_inc
    else:
        high, high_inc = a.high, (a.high_inc and b.high_inc)

    return Interval(
        low=low,
        low_inc=low_inc,
        high=high,
        high_inc=high_inc,
        excluded=a.excluded + b.excluded,
    )


def _apply_clause_to_interval(
    interval: Interval,
    clause: str,
    ecosystem: str,
    parser: Callable[[str], ComparableVersion | None],
) -> Interval | None:
    """Intersect an Interval with a single comparator clause."""
    clause = clause.strip()
    if not clause or clause in {"*", "x", "X"}:
        return interval

    wildcard_target = clause[2:].strip() if clause.startswith("==") else clause
    wild = _expand_wildcard(wildcard_target, ecosystem)
    if wild is not None:
        low_s, high_s = wild
        sub = Interval(
            low=parser(low_s) if low_s else None,
            low_inc=True,
            high=parser(high_s) if high_s else None,
            high_inc=False,
        )
        return _intersect_intervals(interval, sub)

    match = _COMP_TOKEN_RE.match(clause)
    if not match:
        if ecosystem == "npm":
            parts = clause.lstrip("vV").split("-")[0].split(".")
            if len(parts) < 3:
                wild_pair = _expand_wildcard(clause + ".x", ecosystem)
                if wild_pair is not None:
                    low_s, high_s = wild_pair
                    sub = Interval(
                        low=parser(low_s) if low_s else None,
                        low_inc=True,
                        high=parser(high_s) if high_s else None,
                        high_inc=False,
                    )
                    return _intersect_intervals(interval, sub)
        ver = parser(clause)
        if ver is None:
            return None
        return _intersect_intervals(interval, Interval(low=ver, low_inc=True, high=ver, high_inc=True))

    op, raw_ver = match.group(1), match.group(2).strip()
    if op == "^":
        bounds = _expand_caret(raw_ver, ecosystem)
        if bounds is None:
            return None
        low_v, high_v = parser(bounds[0]), parser(bounds[1])
        if low_v is None or high_v is None:
            return None
        return _intersect_intervals(interval, Interval(low=low_v, low_inc=True, high=high_v, high_inc=False))

    if op in {"~", "~="}:
        bounds = _expand_tilde(raw_ver, ecosystem)
        if bounds is None:
            return None
        low_v, high_v = parser(bounds[0]), parser(bounds[1])
        if low_v is None or high_v is None:
            return None
        return _intersect_intervals(interval, Interval(low=low_v, low_inc=True, high=high_v, high_inc=False))

    ver = parser(raw_ver)
    if ver is None:
        return None

    if op in {"==", "==="}:
        return _intersect_intervals(interval, Interval(low=ver, low_inc=True, high=ver, high_inc=True))
    if op == "!=":
        return Interval(
            low=interval.low,
            low_inc=interval.low_inc,
            high=interval.high,
            high_inc=interval.high_inc,
            excluded=interval.excluded + (ver,),
        )
    if op == ">":
        return _intersect_intervals(interval, Interval(low=ver, low_inc=False))
    if op == ">=":
        return _intersect_intervals(interval, Interval(low=ver, low_inc=True))
    if op == "<":
        return _intersect_intervals(interval, Interval(high=ver, high_inc=False))
    if op == "<=":
        return _intersect_intervals(interval, Interval(high=ver, high_inc=True))

    return None


def _split_npm_clauses(range_expr: str) -> list[str]:
    expr = range_expr.strip()
    if not expr:
        return []

    hyphen_match = re.match(r"^([^\s]+)\s+-\s+([^\s]+)$", expr)
    if hyphen_match:
        return [f">={hyphen_match.group(1)}", f"<={hyphen_match.group(2)}"]

    normalized = re.sub(r"(>=|<=|===|==|~=|!=|>|<|\^|~)\s+", r"\1", expr)
    return [tok.strip() for tok in re.split(r"[\s,]+", normalized) if tok.strip()]


def parse_range_to_intervals(range_str: str, ecosystem: str) -> list[Interval] | None:
    """Parse an advisory range or package constraint string into a union of Intervals."""
    eco = "PyPI" if (ecosystem or "").lower() in {"pypi", "pip", "python"} else "npm"
    parser = _parse_pep440 if eco == "PyPI" else _parse_npm_semver

    cleaned = range_str.strip()
    if not cleaned:
        return None

    branches = [b.strip() for b in cleaned.split("||")] if "||" in cleaned else [cleaned]
    intervals: list[Interval] = []

    for branch in branches:
        if not branch:
            continue
        if eco == "PyPI":
            clauses = [c.strip() for c in branch.split(",") if c.strip()]
        else:
            clauses = _split_npm_clauses(branch)

        current: Interval | None = Interval()
        for clause in clauses:
            if current is None:
                break
            current = _apply_clause_to_interval(current, clause, eco, parser)
        if current is None:
            return None
        intervals.append(current)

    return intervals or None


def _version_range_to_intervals(vr: VersionRange) -> list[Interval] | None:
    eco = "PyPI" if (vr.ecosystem or "").lower() in {"pypi", "pip", "python"} else "npm"
    parser = _parse_pep440 if eco == "PyPI" else _parse_npm_semver

    if vr.constraints:
        current: Interval | None = Interval()
        for op, ver in vr.constraints:
            if current is None:
                break
            current = _apply_clause_to_interval(current, f"{op}{ver}", eco, parser)
        return [current] if current is not None else None

    if vr.raw_range:
        return parse_range_to_intervals(vr.raw_range, eco)

    if vr.introduced or vr.fixed or vr.last_affected:
        clauses: list[str] = []
        if vr.introduced and vr.introduced != "0":
            clauses.append(f">={vr.introduced}")
        if vr.fixed:
            clauses.append(f"<{vr.fixed}")
        elif vr.last_affected:
            clauses.append(f"<={vr.last_affected}")
        if not clauses:
            return [Interval()]
        current = Interval()
        for clause in clauses:
            if current is None:
                break
            current = _apply_clause_to_interval(current, clause, eco, parser)
        return [current] if current is not None else None

    return None


def _format_interval(interval: Interval) -> str:
    parts: list[str] = []
    if interval.low is not None:
        op = ">=" if interval.low_inc else ">"
        parts.append(f"{op} {interval.low.raw}")
    if interval.high is not None:
        op = "<=" if interval.high_inc else "<"
        parts.append(f"{op} {interval.high.raw}")
    if interval.excluded:
        parts.extend(f"!= {ex.raw}" for ex in interval.excluded)
    return ", ".join(parts) if parts else "*"


def _highest_fixed_version(
    fixed_versions: list[str] | None,
    ecosystem: str,
) -> ComparableVersion | None:
    if not fixed_versions:
        return None
    parsed = [parse_version(v, ecosystem) for v in fixed_versions]
    valid = [p for p in parsed if p is not None]
    return max(valid) if valid else None


def is_version_affected(
    version_str: str,
    affected_ranges: list[VersionRange],
    ecosystem: str,
    fixed_versions: list[str] | None = None,
) -> VersionCheckResult:
    """Determine whether an exact version falls inside affected ranges or is fixed."""
    parsed_ver = parse_version(version_str, ecosystem)
    if parsed_ver is None:
        return VersionCheckResult(
            is_affected=None,
            comparison_code=CMP_UNPARSABLE,
            explanation=f"Version '{version_str}' could not be parsed as {ecosystem}.",
        )

    if not affected_ranges:
        return VersionCheckResult(
            is_affected=None,
            comparison_code=CMP_UNPARSABLE,
            explanation="Advisory does not specify any machine-comparable affected version range.",
        )

    all_parsed = True
    for vr in affected_ranges:
        intervals = _version_range_to_intervals(vr)
        if not intervals:
            all_parsed = False
            continue
        for iv in intervals:
            if iv.contains(parsed_ver):
                range_label = vr.raw_range or _format_interval(iv)
                return VersionCheckResult(
                    is_affected=True,
                    comparison_code=CMP_EXACT_IN_RANGE,
                    matched_range=range_label,
                    explanation=f"{version_str} is inside affected range ({range_label}).",
                )

    if not all_parsed:
        return VersionCheckResult(
            is_affected=None,
            comparison_code=CMP_UNPARSABLE,
            explanation="Advisory affected version range syntax could not be parsed reliably.",
        )

    highest_fixed = _highest_fixed_version(fixed_versions, ecosystem)
    range_desc = " OR ".join(vr.raw_range for vr in affected_ranges if vr.raw_range) or "affected range"
    if highest_fixed is not None and parsed_ver >= highest_fixed:
        return VersionCheckResult(
            is_affected=False,
            comparison_code=CMP_FIXED_GUARANTEED,
            explanation=f"{version_str} is at or above fixed version {highest_fixed.raw} and outside {range_desc}.",
        )

    return VersionCheckResult(
        is_affected=False,
        comparison_code=CMP_EXACT_OUTSIDE_RANGE,
        explanation=f"{version_str} is outside {range_desc}.",
    )


def check_constraint_overlap(
    constraint_str: str,
    affected_ranges: list[VersionRange],
    ecosystem: str,
    fixed_versions: list[str] | None = None,
) -> ConstraintCheckResult:
    """Check whether a declared constraint overlaps affected ranges or guarantees fixed versions."""
    constraint_intervals = parse_range_to_intervals(constraint_str, ecosystem)
    if not constraint_intervals:
        return ConstraintCheckResult(
            status="unknown",
            comparison_code=CMP_UNPARSABLE,
            explanation=f"Constraint '{constraint_str}' could not be parsed for {ecosystem}.",
        )

    expanded = " || ".join(_format_interval(iv) for iv in constraint_intervals)
    if not affected_ranges:
        return ConstraintCheckResult(
            status="unknown",
            comparison_code=CMP_UNPARSABLE,
            expanded_constraint=expanded,
            explanation="Advisory does not specify an affected version range.",
        )

    parsed_affected: list[tuple[VersionRange, Interval]] = []
    for vr in affected_ranges:
        ivs = _version_range_to_intervals(vr)
        if not ivs:
            return ConstraintCheckResult(
                status="unknown",
                comparison_code=CMP_UNPARSABLE,
                expanded_constraint=expanded,
                explanation="Advisory affected version range could not be parsed reliably.",
            )
        for iv in ivs:
            parsed_affected.append((vr, iv))

    for c_iv in constraint_intervals:
        for vr, a_iv in parsed_affected:
            if c_iv.intersects(a_iv):
                range_label = vr.raw_range or _format_interval(a_iv)
                return ConstraintCheckResult(
                    status="overlaps",
                    comparison_code=CMP_CONSTRAINT_OVERLAPS,
                    expanded_constraint=expanded,
                    explanation=f"Declared constraint ({expanded}) overlaps affected range ({range_label}).",
                )

    highest_fixed = _highest_fixed_version(fixed_versions, ecosystem)
    range_desc = " OR ".join(vr.raw_range or _format_interval(iv) for vr, iv in parsed_affected)
    if highest_fixed is not None and all(
        c_iv.low is not None and c_iv.low >= highest_fixed for c_iv in constraint_intervals
    ):
        return ConstraintCheckResult(
            status="excludes_all",
            comparison_code=CMP_FIXED_GUARANTEED,
            expanded_constraint=expanded,
            explanation=(
                f"Allowed range ({expanded}) guarantees versions at or above fixed version {highest_fixed.raw} "
                f"with no overlap with {range_desc}."
            ),
        )

    return ConstraintCheckResult(
        status="excludes_all",
        comparison_code=CMP_CONSTRAINT_DISJOINT,
        expanded_constraint=expanded,
        explanation=f"Allowed range ({expanded}) has no overlap with affected range ({range_desc}).",
    )


def does_version_satisfy_constraint(
    version_str: str,
    constraint_str: str,
    ecosystem: str,
) -> bool | None:
    """Check whether a lockfile resolved version satisfies its manifest constraint."""
    parsed_ver = parse_version(version_str, ecosystem)
    intervals = parse_range_to_intervals(constraint_str, ecosystem)
    if parsed_ver is None or not intervals:
        return None
    return any(iv.contains(parsed_ver) for iv in intervals)
