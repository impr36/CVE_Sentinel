# CVE Sentinel – CVE Relevance Assessment Tool

> Graduate Coding Assessment – Problem 2
> Candidate: Pratyush Raj
> Submitted version: commit `<<FILL: git rev-parse --short HEAD>>` · Date: `<<FILL: DD-MM-YYYY>>`

<!-- BEFORE SUBMITTING: search this file for "<<FILL" and replace every marker with a real value, then delete this comment. -->

\---

## 1\. What this program does (in plain English)

A **CVE** is a public ID for a known security weakness in a piece of software (for example `CVE-2018-18074`, a bug in the Python package `requests`).

CVE Sentinel answers one question:

> \*\*"Does this CVE matter for this GitHub project?"\*\*

You give it two links:

1. one public **CVE / advisory URL** (NVD or GitHub Advisory Database)
2. one public **GitHub repository URL**

It reads the advisory, looks through the repository's dependency files **remotely through the GitHub API**, compares the versions, and tells you one of four answers with a confidence level and the evidence behind it.

It **never** clones, builds or runs the repository, and it never runs exploit code.

|Outcome|Meaning|
|-|-|
|**Likely affected**|The package is a direct dependency and an exact version is inside the affected range|
|**Likely not affected**|The package is not a direct dependency, or an exact version is clearly outside the affected range|
|**Potentially affected**|The package is present, but we only know a constraint (like `>=2.18`) that could allow a vulnerable version|
|**Unable to determine**|The evidence is missing or can't be matched reliably (we say so instead of guessing)|

Confidence is **High**, **Medium** or **Low** (rules in section 8).

**Requirement solved:** Problem 2 "CVE Relevance Assessment Tool", Graduate Coding Assessment.

### Quick glossary

|Term|Simple meaning|
|-|-|
|Direct dependency|A package the project itself lists in its manifest (e.g. `requirements.txt`, `package.json`)|
|Transitive dependency|A package that one of your dependencies needs. **Not analysed** (out of scope)|
|Manifest|File that lists what a project wants (`package.json`, `requirements.txt`, `pyproject.toml`)|
|Lockfile|File that records the exact versions installed (`package-lock.json`, `poetry.lock`)|
|Constraint|A version rule such as `>=2.18,<3` or `^4.17.15`|
|Affected range|The versions the advisory says are vulnerable, e.g. `< 2.20.0`|

\---

## 2\. Prerequisites

|Item|Requirement|
|-|-|
|OS|Windows 10/11, macOS or Linux (tested on: `<<FILL: your OS + version>>`)|
|Python|3.10 or newer (tested on `<<FILL: e.g. 3.11.9>>`)|
|Internet|Needed for live runs (GitHub API, GitHub Advisory API, NVD API). **Tests run offline.**|
|GitHub token|Optional but recommended. It raises the GitHub limit from 60 to 5,000 requests per hour. A token with **no scopes** is enough (public data only).|

### Dependencies (all free and open source)

|Package|Licence|Used for|
|-|-|-|
|requests|Apache-2.0|HTTP calls to GitHub / advisory APIs|
|packaging|Apache-2.0 / BSD|PEP 440 version comparison (Python)|
|semantic\_version|BSD|npm semver range comparison|
|tomli|MIT|Reading `pyproject.toml` / `poetry.lock` (only needed on Python < 3.11)|
|Jinja2|BSD|HTML report (and web pages)|
|pytest|MIT|Automated tests|
|fastapi, uvicorn, python-multipart|MIT / BSD|Optional web interface (section 5)|

<!-- Keep this table identical to requirements.txt. -->

### Environment variables

|Variable|Required|Purpose|
|-|-|-|
|`GITHUB\_TOKEN`|Optional|GitHub API login (higher rate limit)|
|`NVD\_API\_KEY`|Optional|Higher NVD API rate limit|

Copy `.env.example` to `.env` or set them in your shell. **Never commit a real token.** The tool never prints or saves them.

\---

## 3\. Installation (laptop setup)

```bash
# 1. Unzip the package and enter the folder
cd Pratyush\_Raj\_CodingTest

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows (PowerShell):
.venv\\Scripts\\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) set a GitHub token
# Windows (PowerShell):
$env:GITHUB\_TOKEN="your\_token\_here"
# macOS / Linux:
export GITHUB\_TOKEN="your\_token\_here"
```

\---

## 4\. How to run (command line)

### Usage

```bash
python -m cve\_sentinel <ADVISORY\_URL> <GITHUB\_REPO\_URL> \[--out OUTPUT\_FOLDER]
```

### Sample run

```bash
python -m cve\_sentinel https://nvd.nist.gov/vuln/detail/CVE-2018-18074 https://github.com/<<FILL: owner>>/<<FILL: repo>> --out sample\_outputs/
```

### Expected console output (format example)

```text
<<FILL: paste a REAL, short console output from your final run. It should look like this:>>

Advisory   : CVE-2018-18074 (PyPI / requests, affected < 2.20.0, fixed 2.20.0)
Repository : owner/repo @ a1b2c3d – 2 modules scanned
Outcome    : Likely affected   (Confidence: High)
Reason     : requests 2.19.1 resolved in poetry.lock is within < 2.20.0
Reports    : sample\_outputs/CVE-2018-18074\_repo.json, .html
```

### Exit codes

|Code|Meaning|
|-|-|
|0|A report was produced (any of the four outcomes, including *Unable to determine*)|
|2|Invalid or unsupported advisory URL (nothing was fetched)|
|3|Invalid GitHub URL, or repository not found / private|
|4|GitHub or advisory service failed, timed out, or the rate limit was hit before an assessment could start|
|1|Unexpected internal error (a short message is shown, details only with `--debug`)|

### Output files

|File|Description|
|-|-|
|`<CVE>\_<repo>.json`|Machine-readable result (schema in `docs/DESIGN.md`)|
|`<CVE>\_<repo>.html`|Human-readable report: summary, advisory details, repository evidence, reasoning trail, limitations|

### Supported inputs

|Input|Accepted formats|
|-|-|
|Advisory URL|`https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN…` or `https://github.com/advisories/GHSA-xxxx-xxxx-xxxx`|
|Repository URL|`https://github.com/<owner>/<repo>` (public repositories only)|

### Supported repository files

|Ecosystem|Manifests|Lockfiles|
|-|-|-|
|Python (PyPI)|`requirements\*.txt`, `constraints\*.txt`, `pyproject.toml`, `Pipfile`, `setup.py` (AST static), `setup.cfg`|`poetry.lock`, `Pipfile.lock`|
|Node.js (npm)|`package.json`|`package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`|

Files that are **found but not parsed** (`yarn.lock`, `pnpm-lock.yaml`) are listed in the report's limitations, so you can see what the tool did not read.

### CLI `assess` subcommand (JSON / HTML / Markdown)

```bash
python -m CVE_Tool assess <ADVISORY_URL> <GITHUB_REPO_URL> --format all --output-dir ./reports
# Or once installed via pip install -e .:
cve-sentinel assess <ADVISORY_URL> <GITHUB_REPO_URL> --format json|html|md|all --output-dir ./reports
```

Exit codes for `assess`: `0` = success, `2` = validation error, `3` = network/API/repository error.

<!-- If you implement more parsers, move them into the table above and update section 9. -->

\---

## 5\. Web interface (optional)

The web page is a thin layer on top of the same engine (`pipeline.assess()`). It contains **no assessment logic**.

```bash
uvicorn web.app:app --host 127.0.0.1 --port 8000
```

Then open [http://127.0.0.1:8000](http://127.0.0.1:8000), paste the two URLs, and press **Assess**. The result page shows the outcome, confidence, evidence, reasoning trail, and download links for the JSON and HTML reports.

It binds to `127.0.0.1` only (this laptop). Full design: `docs/GUI\_DESIGN.md`.

<!-- Delete this whole section (and fastapi/uvicorn/python-multipart above) if the web interface is not part of the submitted version. -->

\---

## 6\. Sample inputs and outputs

The `sample\_outputs/` folder has real reports made by this tool:

|#|Advisory|Repository (commit tested)|Outcome|Confidence|Files|
|-|-|-|-|-|-|
|1|`<<FILL>>`|`<<FILL: owner/repo @ sha>>`|Likely affected|High|`<<FILL>>.json`, `.html`|
|2|`<<FILL>>`|`<<FILL>>`|Likely not affected|High||
|3|`<<FILL>>`|`<<FILL>>`|Potentially affected|Medium||
|4|`<<FILL>>`|`<<FILL>>`|Unable to determine|Low||

> Public repositories change over time. Re-running these later may give a different result if the repository has updated its dependencies.

\---

## 7\. Running the tests

```bash
pytest -v
```

* All tests run **offline** using saved API responses and sample files in `tests/fixtures/`.
* One live test (`TC\_CVE\_025`) needs internet and is skipped by default. Run it with `pytest -m live`.
* Test IDs (`TC\_CVE\_001` … `TC\_CVE\_025`) match the rows in `docs/test\_results.xlsx`.
* Last full run: `<<FILL: N>>` passed, `<<FILL: 0>>` failed on commit `<<FILL: hash>>`, `<<FILL: date>>`.

What is tested, in one line each: exact vulnerable / fixed versions, absent package, constraint overlap, unpinned and unparseable versions, bad URLs, missing repo, unsupported ecosystem, advisory conditions, conflicting versions, advisory failures, malformed files, rate limit and timeout, NVD-only mapping, version-ordering edge cases, npm caret rules, multiple ranges, name normalisation, monorepo, and report contents.

\---

## 8\. How the decision is made

**Step by step**

1. Check both URLs are valid.
2. Fetch the advisory and find the affected package, ecosystem, affected ranges, fixed versions, severity and conditions.
3. List the repository's files with one GitHub API call and fetch only the dependency files we need.
4. Group files by folder (each folder with a manifest is a *module*) and find the package among the **direct** dependencies.
5. Pick the best version evidence: **lockfile** first, then an exact pin (`==2.19.1`), then a constraint (`>=2.18`).
6. Compare with the advisory's affected range using the right version rules (PEP 440 for Python, npm semver for Node.js).
7. Look at a few source files for imports of the package (supporting evidence only).
8. Produce the outcome, confidence, reasoning trail and reports.

**Outcome rules**

|#|Situation|Outcome|Confidence|
|-|-|-|-|
|1|Advisory can't be retrieved, ecosystem unsupported, or package can't be mapped|Unable to determine|Low|
|2|Package is not a direct dependency in any module|Likely not affected (+ transitive note)|High|
|3|Exact version known and **inside** the affected range|Likely affected|High|
|4|Exact version known and **outside** the affected range|Likely not affected|High|
|5|Only a constraint, and it overlaps the affected range|Potentially affected|Medium|
|6|Only a constraint, and it excludes every affected version|Likely not affected|Medium|
|7|Package present but no version at all (`requests`)|Potentially affected|Low|
|8|Version can't be parsed (git URL, local path)|Unable to determine|Low|
|9|No supported manifest could be read at all|Unable to determine|Low|

**Confidence rules** – start at High, then apply the lowest cap that applies:

|Cap|When|
|-|-|
|**Medium**|Only a constraint is known · an advisory condition (OS, setting, feature) can't be verified · lockfile and manifest disagree (lockfile is used) · a supported file was skipped as malformed|
|**Low**|Package mapped only from NVD CPE data (heuristic) · no or unparseable version · two files of the same priority disagree · the lockfile doesn't satisfy its own manifest (stale) · the GitHub file listing was cut off|

**Special cases**

* **Conflicting versions:** lockfile beats manifest. The conflict is listed in the report. Two files of equal priority that disagree give *Potentially affected / Low*.
* **Several ranges** (e.g. `< 0.2.1` and `>= 1.0.0, < 1.2.3`): all ranges are combined; every fixed version is shown.
* **Several modules (monorepo):** each module is assessed separately. The overall result is the most severe one: Likely affected > Potentially affected > Unable to determine > Likely not affected.
* **Advisory conditions:** they never change the version result, but they cap confidence at Medium unless the repository evidence confirms them. They are shown in a separate layer.
* **Code-use evidence:** finding an import supports the result. **Not** finding one never lowers it, because a quick search can miss indirect use.

The report always keeps four layers apart: **package/version applicability · code-use evidence · configuration evidence · overall assessment**.

\---

## 9\. Project structure

```text
Pratyush\_Raj\_CodingTest/
├── cve\_sentinel/
│   ├── \_\_main\_\_.py            # CLI entry point
│   ├── models.py              # Shared dataclasses (Advisory, Dependency, Evidence, Result)
│   ├── validators.py          # Input URL validation
│   ├── advisory\_service.py    # Advisory retrieval + parsing (GHSA API, NVD fallback)
│   ├── github\_service.py      # GitHub API access (tree, raw files, rate limits)
│   ├── parsers/
│   │   ├── python\_parser.py   # requirements\*.txt, pyproject.toml, poetry.lock
│   │   └── node\_parser.py     # package.json, package-lock.json
│   ├── dependency\_analyzer.py # Direct deps per module, declared + resolved versions
│   ├── version\_engine.py      # Ecosystem-specific range comparison
│   ├── evidence\_analyzer.py   # Imports, conditions, conflicts
│   ├── decision\_engine.py     # Outcome + confidence + reasoning trail
│   ├── pipeline.py            # assess(advisory\_url, repo\_url) orchestration
│   ├── report\_generator.py    # JSON + HTML reports
│   └── templates/report.html
├── web/                                # Optional web interface

│   │

│   ├── \_\_init\_\_.py

│   ├── app.py                          # Web application entry point

│   ├── routes.py                       # Web page routes

│   ├── api.py                          # Assessment API endpoints

│   ├── schemas.py                      # Request/response validation

│   ├── config.py                       # Web application configuration

│   │

│   ├── services/

│   │   ├── \_\_init\_\_.py

│   │   └── assessment\_service.py       # Calls core assessment pipeline

│   │

│   ├── templates/

│   │   ├── base.html                   # Common layout

│   │   ├── index.html                  # Main assessment page

│   │   ├── results.html                # Assessment results

│   │   └── error.html                  # Error page

│   │

│   └── static/

│       ├── css/

│       │   └── style.css               # Interface styling

│       │

│       ├── js/

│       │   ├── main.js                 # Form interactions

│       │   └── results.js              # Results rendering

│       │

│       └── images/

│           └── logo.svg                # Application logo

│                     # optional web interface (section 5)
├── tests/
│   ├── fixtures/
│   └── test\_\*.py
├── sample\_outputs/
├── docs/
│   ├── DESIGN.md
│   ├── GUI\_DESIGN.md
│   └── test\_results.xlsx
├── LLM\_DECLARATION.md
├── chatlogs/
├── requirements.txt
├── .env.example
└── README.md
```

<!-- Update this tree to match your final code exactly. -->

\---

## 10\. Assumptions

1. **Direct dependency = declared in a manifest** (`requirements\*.txt`, `pyproject.toml`, `package.json`). Lockfiles are used only to find the exact version of those packages.
2. **Lockfile beats manifest** when both exist for the same module. Any disagreement is recorded.
3. A constraint that **excludes every vulnerable version** gives *Likely not affected* with *Medium* confidence (it is not an exact version).
4. Advisory **conditions** are treated as *unverified* unless repository evidence confirms them, and they cap confidence at Medium.
5. Package data comes preferably from the **GitHub Advisory Database** (package-level). NVD CPE-only data gives a heuristic mapping, capped at Low.
6. Each folder containing a manifest is one **module**. The overall result is the most severe module result (section 8).
7. Dependencies in dev/test sections still count as direct dependencies. The section is shown in the report.
8. The repository is analysed at the **latest commit of its default branch**. The commit SHA is recorded in the report.

\---

## 11\. Known limitations

* **Transitive dependencies are not analysed** (out of scope). *Likely not affected* because a package is absent from direct dependencies does **not** rule out a transitive dependency. The report says this every time.
* The tool does not prove exploitability, run code, or guess the production environment.
* Not parsed (listed as limitations in the report): `Pipfile`, `Pipfile.lock`, `yarn.lock`, `pnpm-lock.yaml`, `setup.py`, `setup.cfg`.
* `requirements.txt` features not resolved: `-r` includes, `-c` constraints, environment markers (recorded as unverified conditions), git/URL requirements (recorded as unparseable).
* npm `overrides` / `resolutions` and pip constraint files can change the real installed version; they are not applied.
* Import search looks at a limited number of source files (to save API calls), so a missing import is weak evidence. Some packages are imported under a different name than their package name (e.g. `PyYAML` → `yaml`); only a small alias list is built in.
* Very large repositories: the GitHub file listing can be cut off. This is reported and lowers confidence.
* Only PyPI and npm are supported. Other ecosystems give *Unable to determine*.
* Results describe the repository at the time of the run.

\---

## 12\. Error handling

|Situation|What happens|
|-|-|
|Invalid / unsupported advisory URL|Clear message listing supported sources, exit code 2|
|Invalid GitHub URL|Clear message with the expected format, exit code 3|
|Repository missing or private|"Not found or private (public repositories only)", exit code 3|
|Advisory can't be retrieved or parsed|Report with *Unable to determine / Low* and the reason, exit code 0|
|Product can't be mapped to PyPI/npm|*Unable to determine / Low* and the reason|
|Version can't be determined|*Potentially affected* or *Unable to determine*, with the reason|
|Malformed manifest / lockfile|File skipped and listed in limitations; other files still analysed|
|API failure, timeout or rate limit|Clear message (with reset time if known), exit code 4|
|Unsupported version syntax or condition|Recorded; confidence lowered or *Unable to determine*|

\---

## 13\. Security notes

* Repository content is only **read and parsed**, never executed.
* Only parsers from the standard/trusted libraries are used (`json`, `tomllib`/`tomli`); no `eval` or `pickle`.
* The tool builds API addresses itself from the validated IDs (`CVE-…`, `owner/repo`). It never fetches an arbitrary URL typed by the user.
* All HTTP calls have timeouts. Downloaded file size is limited to `<<FILL: N>>` MB.
* Tokens come from environment variables only and are never written to reports, logs or web pages.
* HTML output is escaped (Jinja2 autoescape), so text copied from advisories or repositories cannot inject scripts.

\---

## 14\. LLM usage

See `LLM\_DECLARATION.md`. The complete, unedited chat logs are in `chatlogs/`.

\---

## 15\. Requirements Traceability Matrix (R1–R12)

|Req|Requirement Summary|Module / Function|Automated Test(s)|
|-|-|-|-|
|R1|Validate NVD, GHSA, and GitHub repo URLs (`.git`, `/tree/<branch>`)|`CVE_Tool/validators.py`: `parse_advisory_url`, `parse_repo_url`|`tests/test_validators.py` (`test_tc_cve_007_*`, `test_tc_cve_009_*`, `test_r1_repo_url_tree_branch_and_rejections`)|
|R2|Multi-source advisory retrieval (NVD 2.0 + GHSA + OSV.dev) & provenance|`CVE_Tool/advisory_service.py`: `AdvisoryService.fetch_advisory`, `_merge_advisories`|`tests/test_advisory.py` (`test_tc_cve_008_*`, `test_r2_nvd_osv_cross_reference_and_provenance`)|
|R3|Extract CVE/aliases, ranges, CVSS, CWE, verifiable conditions, tagged refs|`CVE_Tool/advisory_service.py`: `_extract_conditions`, `_parse_nvd_record`, `_parse_osv_record`|`tests/test_advisory.py` (`test_tc_cve_014_*`, `test_tc_cve_015_*`, `test_r3_conditions_verifiable_and_tagged_references`)|
|R4|Remote-only GitHub API analysis, file/byte budgets, telemetry, `GITHUB_TOKEN`|`CVE_Tool/github_service.py`: `GitHubService`, `get_api_usage`|`tests/test_github.py` (`test_tc_cve_010_*`, `test_tc_cve_017_*`, `test_tc_cve_018_*`, `test_r4_budget_caching_and_api_usage`)|
|R5|Discover Python/Node manifests & lockfiles anywhere, skip vendored dirs|`CVE_Tool/dependency_analyzer.py` + `CVE_Tool/parser/` (`python_parser.py`, `node_parser.py`)|`tests/test_python_parser.py`, `tests/test_node_parser.py`, `tests/test_dependencies.py` (`test_tc_cve_016_*`)|
|R6|Direct dependency per module, scope, normalization, `transitive (lockfile only)`|`CVE_Tool/dependency_analyzer.py`: `analyze_repository_dependencies`, `resolve_package_in_module`|`tests/test_dependencies.py` (`test_tc_cve_025_*`, `test_tc_cve_028_*`, `test_r6_scopes_and_transitive_lockfile_only`), `tests/test_assessment.py` (`test_tc_cve_027_*`)|
|R7|Capture declared constraint, resolved version, `declared`/`resolved`/`unknown`, conflicts|`CVE_Tool/dependency_analyzer.py`: `resolve_package_in_module`|`tests/test_assessment.py` (`test_tc_cve_013_*`), `tests/test_dependencies.py` (`test_r7_version_kind_distinction`)|
|R8|PEP 440 & npm semver comparisons with 6 canonical comparison codes|`CVE_Tool/version_engine.py`: `is_version_affected`, `check_constraint_overlap`|`tests/test_versions.py` (`test_tc_cve_019_*`..`023_*`, `test_r8_all_six_comparison_codes`)|
|R9|Bounded static code-use (`vulnerable_symbol` vs `package_only`) & config inspection|`CVE_Tool/evidence_analyzer.py`: `inspect_code_use_evidence`, `inspect_configuration_evidence`|`tests/test_evidence_analyzer.py` (`test_r9_vulnerable_symbol_and_config_condition_matching`)|
|R10|Four separate assessment dimensions & deterministic combination rules|`CVE_Tool/decision_engine.py`: `_build_four_dimensions`, `build_assessment_result`|`tests/test_assessment.py` (`test_r10_four_dimensions_and_truncated_tree`)|
|R11|Single outcome + confidence level with full decision trace|`CVE_Tool/decision_engine.py`: `assess_module`, `build_assessment_result`|`tests/test_assessment.py` (`test_tc_cve_001_*`..`006_*`, `test_tc_cve_011_*`, `test_tc_cve_012_*`, `test_tc_cve_024_*`, `test_tc_cve_026_*`)|
|R12|Canonical JSON (`docs/report.schema.json`), 13-section HTML, Markdown & CLI|`CVE_Tool/reporting/` (`canonical.py`, `json_renderer.py`, `html_renderer.py`, `markdown_renderer.py`), `CVE_Tool/__main__.py`|`tests/test_reports.py` (`test_tc_cve_029_*`), `tests/test_pipeline.py` (`test_r12_*`), `tests/test_web.py`|

