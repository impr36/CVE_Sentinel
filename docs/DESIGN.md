# CVE Sentinel — Architecture & Design Decisions

## 1. Data-Source Authority & Provenance (R2)

| Field | Authoritative Source | Why | Fallback |
|---|---|---|---|
| CVE ID, description, published date, CVSS, CWE, reference tags | **NVD CVE API 2.0** (`services.nvd.nist.gov`) | NVD is the canonical CVE numbering/scoring registry with normalized CVSS v3.x/v2 vectors and CWEs. | GitHub Advisory Database / OSV.dev |
| Affected package, ecosystem, affected & fixed version ranges, aliases | **GitHub Advisory Database** (`api.github.com/advisories`) & **OSV.dev** (`api.osv.dev`) | NVD CPE strings lack ecosystem package names (e.g., PyPI vs npm) and structured patch bounds; GHSA/OSV provide exact ecosystem package coordinates. | NVD CPE heuristic (confidence capped at Low) |
| Affected symbols / vulnerable modules | **OSV.dev** `ecosystem_specific.imports` | OSV records machine-readable affected function/module paths where available. | Regex extraction from advisory description |

Every advisory object records field-level `provenance` so reviewers can audit which API produced each claim.

## 2. Four-Dimension Combination Rules (R10)

CVE Sentinel evaluates and reports four independent dimensions:
1. **Package / Version Applicability** (direct manifest discovery, lockfile resolution, PEP 440 / npm semver comparison)
2. **Code-Use Evidence** (bounded static search for package imports and advisory-mentioned symbols)
3. **Configuration Evidence** (bounded inspection of `Dockerfile`, compose files, `.env.example`, `settings*.py`, CI workflows against advisory conditions)
4. **Overall Assessment** (deterministic outcome + confidence)

| Package / Version | Code-Use | Configuration | Overall Outcome | Confidence |
|---|---|---|---|---|
| `exact-in-range` | Any (supporting only) | None or confirmed | `Likely affected` | `High` (unless conflict/truncation/heuristic) |
| `exact-in-range` | Any | Unverified or contradicted | `Likely affected` | `Medium` (capped) |
| `constraint-overlaps` | Any | Any | `Potentially affected` | `Medium` (capped at `Low` if heuristic/truncated) |
| `exact-outside-range` / `fixed-guaranteed` | Any | Any | `Likely not affected` | `High` (exact) / `Medium` (constraint-disjoint) |
| Direct dependency absent | N/A | N/A | `Likely not affected` | `High` (notes `transitive (lockfile only)` if found) |
| Advisory/repo/version unresolvable | Any | Any | `Unable to determine` | `Low` |

## 3. Design Decisions & Trade-offs

1. **Remote API-only analysis (no git clone or build):** We fetch only the recursive git tree and selected manifest, lockfile, source, and config files over HTTPS. This eliminates arbitrary code execution from untrusted `setup.py` or build scripts, at the trade-off of being bounded by GitHub API rate limits and tree truncation on massive monorepos.
2. **Static AST parsing for `setup.py` instead of execution:** Running `setup.py` exposes the host to malicious code; parsing it with Python's `ast` module safely extracts literal `install_requires` lists, while accepting that dynamic computed dependencies cannot be resolved.
3. **Multi-source advisory cross-referencing (NVD + GHSA + OSV.dev):** Relying on NVD alone forces brittle CPE-to-package guesses, whereas merging NVD metadata with GHSA and OSV.dev gives authoritative package ranges and symbols at the cost of extra HTTP calls cached per run.
4. **Lockfile precedence with explicit conflict recording:** Exact resolved lockfile versions override broad manifest constraints because lockfiles reflect installed artifacts, while any manifest-vs-lockfile disagreement caps confidence at `Medium` and is surfaced in the report.
5. **Separating Outcome from Confidence:** A repository with `requests>=2.18.0` and no lockfile is `Potentially affected` (`Medium`), while an unverified OS condition on an exact vulnerable pin stays `Likely affected` (`Medium`) rather than hiding risk behind `Unable to determine`.
6. **Bounded non-exhaustive code/config inspection:** Inspecting up to 12 source files and 8 config files per module keeps latency low and respects API budgets; therefore, finding a vulnerable symbol increases reviewer confidence, while finding nothing never marks a vulnerable version safe.
7. **Canonical Report Model (`CVE_Tool/reporting/`) + JSON Schema (`docs/report.schema.json`):** Serializing JSON, self-contained HTML, and Markdown from one `CanonicalReport` dataclass prevents drift across formats and enables browser PDF export via `@media print` without heavy server-side PDF libraries.
8. **Local SQLite persistence under `data/`:** Storing assessment summaries and JSON snapshots in `data/assessments.db` enables fast search, outcome filtering, sorting, and 20-item pagination on `/history` with zero external database setup.
