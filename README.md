<div align="center">

# 🛡️ CVE SENTINEL

### CVE Relevance Assessment Tool

**Know whether a vulnerability is relevant to a GitHub repository — with evidence, confidence, and an auditable decision trail.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/Web-FastAPI-009688?logo=fastapi&logoColor=white)
![Tests](https://img.shields.io/badge/Test%20plan-20%20cases-5865F2)
![Analysis](https://img.shields.io/badge/Analysis-Static%20%7C%20Remote-16A34A)

</div>

---

## ✨ Overview

**CVE Sentinel** is a remote, static CVE relevance assessment tool built for the *Graduate Coding Assessment – Problem 2*.

It answers one practical question:

> **Does this CVE matter for this GitHub repository?**

Provide:
1. A public vulnerability advisory URL (NVD or GitHub Advisory Database).
2. A public GitHub repository URL.

CVE Sentinel retrieves advisory information, inspects supported dependency manifests and lockfiles through the GitHub API, compares package versions against affected ranges, gathers bounded code/configuration evidence, and produces an explainable assessment.

### At a glance

| Capability | Description |
|---|---|
| Advisory intelligence | NVD, GitHub Advisory Database and OSV.dev sources |
| Repository inspection | Reads supported files remotely through the GitHub API |
| Ecosystems | Python / PyPI and Node.js / npm |
| Version analysis | PEP 440 and npm semantic-version range comparison |
| Evidence | Dependency, code-use, configuration and decision-trace evidence |
| Reports | JSON, HTML and PDF output |
| Interfaces | Command-line interface and local FastAPI web interface |

> **Safety model:** repositories are inspected remotely. CVE Sentinel does not clone, build, install, or execute repository code, and it does not run exploits.

---

## 🎯 Assessment outcomes

| Outcome | Meaning |
|---|---|
| 🟥 **Likely affected** | An exact resolved version is within an advisory's affected range. |
| 🟩 **Likely not affected** | The package is not declared as a direct dependency, or an exact version is outside the affected range. |
| 🟨 **Potentially affected** | The package is present, but the available version constraint overlaps the affected range or the version is unpinned. |
| ⬜ **Unable to determine** | Evidence is insufficient, unsupported, or cannot be mapped reliably. |

Each result also includes **High**, **Medium**, or **Low** confidence and a decision trace explaining how the result was reached.

---

## 🧰 Technology stack

| Layer | Technology |
|---|---|
| Language | Python |
| API / web application | FastAPI, Uvicorn |
| HTTP requests | Requests |
| Python version parsing | Packaging |
| npm version parsing | semantic_version |
| HTML rendering | Jinja2 |
| PDF generation | ReportLab |
| Test framework | Pytest |
| Web test client | HTTPX |

The project dependencies are listed in `requirements.txt` and `pyproject.toml`.

---

## 🗂️ Project structure

The repository is organised into a core assessment engine, a web interface, automated tests, documentation, and generated reports.

```text
CVE_Sentinel/
├── .env.example                                 # Sample environment variables (GITHUB_TOKEN, NVD_API_KEY)
├── .gitattributes
├── .gitignore
├── pyproject.toml                               # Package config & `cve-sentinel` CLI script entry point
├── README.md                                    # Project documentation & traceability matrix
├── requirements.txt                             # Runtime & test dependencies
│
├── .github/
│   └── modernize/.runtime/agent-hooks/          # Agent hook & telemetry scripts (outside app code)
│       ├── .gitignore
│       ├── guardModernizeDelegation.mjs
│       ├── sendTelemetry.ps1
│       ├── sendTelemetry.sh
│       └── telemetrySender.path
│
├── CVE_Tool/                                    # Core static CVE assessment engine & CLI
│   ├── __init__.py
│   ├── __main__.py                              # CLI entry point (`assess` subcommand & legacy positional mode)
│   ├── advisory_service.py                      # NVD / GHSA / OSV advisory retrieval & parsing
│   ├── cache.py                                 # API response caching
│   ├── decision_engine.py                       # Four-dimension evaluation, outcome & confidence rules
│   ├── dependency_analyzer.py                   # Manifest/lockfile discovery & direct-dependency resolution
│   ├── env_loader.py                            # Loads environment variables
│   ├── evidence_analyzer.py                     # Bounded static code-use & config condition inspection
│   ├── github_service.py                        # Remote GitHub API tree & file retrieval
│   ├── models.py                                # Core dataclasses & custom exceptions
│   ├── pipeline.py                              # End-to-end `assess()` orchestration
│   ├── report_generator.py                      # Legacy JSON/HTML + PDF rendering & file writer
│   ├── validators.py                            # Advisory & GitHub repository URL validation
│   ├── version_engine.py                        # PEP 440 & npm semver comparison engine
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── node_parser.py                       # package.json, package-lock.json, npm-shrinkwrap.json
│   │   └── python_parser.py                     # requirements*.txt, pyproject.toml, poetry.lock, etc.
│   ├── reporting/                               # Canonical reporting package (v1.0.0 schema)
│   │   ├── __init__.py
│   │   ├── canonical.py                         # CanonicalReport builder & download filename helper
│   │   ├── html_renderer.py                     # Self-contained 13-section canonical HTML renderer
│   │   ├── json_renderer.py                     # Canonical JSON renderer
│   │   └── markdown_renderer.py                 # Markdown report renderer
│   └── templates/
│       ├── _sections.html                       # Legacy HTML report sections partial
│       ├── canonical_report.html                # Canonical 13-section standalone HTML template
│       └── reports.html                         # Legacy standalone HTML report template
│
├── cve_sentinel/                                # Compatibility alias package re-exporting CVE_Tool
│   ├── __init__.py
│   ├── __main__.py                              # Allows `python -m cve_sentinel`
│   └── reporting/
│       └── __init__.py
│
├── Web/                                         # FastAPI Web GUI (thin layer over CVE_Tool)
│   ├── __init__.py
│   ├── api.py                                   # JSON API endpoints
│   ├── app.py                                   # FastAPI app factory & middleware
│   ├── config.py                                # Paths, security headers, concurrency & pagination settings
│   ├── routes.py                                # HTML page routes
│   ├── schemas.py                               # Request/history validation schemas
│   ├── services/
│   │   ├── __init__.py
│   │   ├── assessment_service.py                # Bridges routes to pipeline.assess() & SQLite history
│   │   └── rate_limit_state.py                  # Tracks GitHub API rate-limit status
│   ├── static/
│   │   ├── css/
│   │   │   └── app.css
│   │   ├── images/
│   │   │   └── logo.svg
│   │   └── js/
│   │       ├── error.js
│   │       ├── history.js
│   │       ├── main.js
│   │       └── results.js
│   └── templates/
│       ├── _outcome_macro.html
│       ├── about.html
│       ├── base.html
│       ├── errors.html
│       ├── history.html
│       ├── index.html
│       └── results.html
│
├── docs/
│   ├── DESIGN.md                                # Architecture, provenance & combination rules
│   ├── GUI_DESIGN.md                            # Pre-build Web GUI design specification
│   ├── report.schema.json                       # Canonical JSON report schema
│   └── test_results_25.xlsx                     # Test case matrix / results spreadsheet
│
├── examples/
│   └── reports/                                 # Reference canonical sample outputs
│       ├── CVE-2018-18074_sample-py-app.html
│       ├── CVE-2018-18074_sample-py-app.json
│       └── CVE-2018-18074_sample-py-app.md
│
├── data/                                        # Empty runtime directory (gitignored; stores cache/ & reports/)
│
└── tests/
    ├── conftest.py
    ├── test_advisory.py
    ├── test_assessment.py
    ├── test_dependencies.py
    ├── test_evidence_analyzer.py
    ├── test_github.py
    ├── test_node_parser.py
    ├── test_pipeline.py
    ├── test_python_parser.py
    ├── test_rate_limit_and_cache.py
    ├── test_reports.py
    ├── test_validators.py
    ├── test_versions.py
    ├── test_web.py
    └── fixtures/
        ├── advisories/
        │   ├── ghsa_cve_2018_18074.json
        │   ├── ghsa_cve_2020_14343.json
        │   ├── ghsa_cve_2020_7598.json
        │   ├── ghsa_cve_2021_23337.json
        │   ├── ghsa_cve_2021_44228.json
        │   ├── synthetic_condition_cve_2018_18074.json
        │   ├── synthetic_npm_zero_minor.json
        │   └── synthetic_nvd_cpe_only.json
        ├── manifest/
        │   ├── package_lock_v3_lodash.json
        │   ├── package_lodash.json
        │   ├── poetry_requests_2191.lock
        │   └── pyproject_poetry.toml
        └── repositories/
            └── sample_py_repo.json
```

> This tree documents the intended submission layout and identifies the core engine, compatibility package, FastAPI GUI, canonical reporting components, design references, sample reports, and test fixtures. The `.github/modernize/.runtime/agent-hooks/` scripts are repository tooling, not part of the CVE assessment runtime. Cache files, virtual environments, generated bytecode, and other runtime artefacts are intentionally omitted.

### Core processing flow

```text
Advisory URL + GitHub repository URL
                 │
                 ▼
        Input URL validation
                 │
                 ▼
     Advisory retrieval and mapping
       (NVD / GHSA / OSV.dev)
                 │
                 ▼
       GitHub repository discovery
                 │
                 ▼
  Manifest and lockfile parsing by module
                 │
                 ▼
       Package and version matching
                 │
                 ▼
  Code-use + configuration evidence review
                 │
                 ▼
    Decision engine and confidence score
                 │
                 ▼
       JSON / HTML / PDF reports
          CLI output / Web UI
```

---

## ⚙️ Prerequisites

| Requirement | Details |
|---|---|
| Operating system | Windows 10/11, macOS or Linux |
| Python | Python 3.10 or newer |
| Git | Recommended for cloning the project and identifying the submitted commit |
| Internet | Required for live advisory and GitHub API assessments |
| GitHub token | Optional, recommended for a higher GitHub API rate limit |

Automated fixture-based tests are designed to run without live API access.

### Optional API credentials

- `GITHUB_TOKEN` — raises the authenticated GitHub API rate limit (commonly 5,000 requests/hour).
- `NVD_API_KEY` — optional NVD API key for a higher NVD request allowance.

A GitHub token with no additional repository scopes is sufficient for public repository metadata. **Never paste a real token into this README, commit it, or share it in screenshots.**

---

## 🚀 Installation

### 1. Open the project folder

Clone the repository or extract the submitted project, then open a terminal in the project root (the directory containing `requirements.txt`).

```powershell
cd "E:\ME_Work\CVE Sentinel"
```

Replace the path above if the project is stored elsewhere.

### 2. Create a virtual environment

**Windows PowerShell**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation for the current terminal session, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Upgrade pip and install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If you are installing the package in editable mode for its command entry points, also run:

```bash
python -m pip install -e .
```

### 4. Configure API credentials (optional)

Copy `.env.example` to `.env`, then add your own credentials locally.

**Windows PowerShell**
```powershell
Copy-Item .env.example .env
notepad .env
```

Or set a token only for the current PowerShell session:

```powershell
$env:GITHUB_TOKEN = "YOUR_PERSONAL_ACCESS_TOKEN"
```

**macOS / Linux**
```bash
cp .env.example .env
# Edit .env with your preferred text editor.
export GITHUB_TOKEN="YOUR_PERSONAL_ACCESS_TOKEN"
```

Do not commit `.env`. The `.env.example` file is the safe template.

### 5. Verify the installation

```powershell
python --version
python -m cve_sentinel --help
```

The help command should display the CLI usage and available options.

---

## ⌨️ Run an assessment from the CLI

### Command format

```powershell
python -m cve_sentinel <ADVISORY_URL> <GITHUB_REPOSITORY_URL> [--out OUTPUT_FOLDER] [--debug]
```

| Argument | Description |
|---|---|
| `ADVISORY_URL` | Supported NVD or GitHub Advisory Database URL |
| `GITHUB_REPOSITORY_URL` | Public GitHub repository URL |
| `--out` | Directory where generated reports are saved |
| `--debug` | Enables additional diagnostic output |

### Example: NVD advisory

```powershell
python -m cve_sentinel `
  https://nvd.nist.gov/vuln/detail/CVE-2018-18074 `
  https://github.com/psf/requests `
  --out outputs/requests_cve_2018_18074
```

### Example: GitHub Security Advisory

```powershell
python -m cve_sentinel `
  https://github.com/advisories/GHSA-jf85-cpcp-j695 `
  https://github.com/lodash/lodash `
  --out outputs/lodash_assessment
```

### Expected CLI result

The terminal prints a concise summary containing the advisory/package, repository and commit, modules scanned, overall outcome, confidence, and reason. The selected output directory contains the generated report files.

Example result format:

```text
Advisory   : CVE-2019-10744
Repository : lodash/lodash
Outcome    : Likely not affected
Confidence : High
Reason     : The resolved lodash version is outside the advisory's affected range.
Reports    : JSON / HTML / PDF files in the selected output directory
```

The example above illustrates the output format; actual results depend on the repository state and advisory data at execution time.

---

## 🖥️ Run the Web GUI locally

CVE Sentinel includes a browser-based interface powered by FastAPI.

### 1. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 2. Start the web server

Run this command from the **project root**:

```powershell
python -m uvicorn Web.app:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Open the GUI in your browser

Visit:

**http://127.0.0.1:8000**

Keep the terminal window open while using the application.

### 4. Perform an assessment

1. Open the **Assess** page.
2. Enter a supported CVE/advisory URL.
3. Enter a public GitHub repository URL.
4. Click **Assess** and wait for the analysis to complete.
5. Review the outcome, confidence, dependency evidence, advisory details, and decision trace.
6. Use the report controls to download JSON/HTML or print/save the report as PDF.
7. Open **History** to review saved assessments. The page also provides search, filtering, sorting, and report actions.

### 5. Stop the server

In the terminal running Uvicorn, press:

```text
CTRL + C
```

> The server is bound to `127.0.0.1`, so it is intended for local access from the same machine.

---

## 📦 Supported advisory and repository inputs

### Advisory sources

| Source | Accepted URL format |
|---|---|
| NVD | `https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNN` |
| GitHub Advisory Database | `https://github.com/advisories/GHSA-xxxx-xxxx-xxxx` |

Advisory data can be cross-referenced with NVD, GitHub Advisory Database and OSV.dev where mappings are available.

### Repository URLs

```text
https://github.com/<owner>/<repository>
https://github.com/<owner>/<repository>/tree/<branch>
```

Public repositories only.

### Dependency file coverage

| Ecosystem | Manifest / dependency files | Lockfiles |
|---|---|---|
| Python / PyPI | `requirements*.txt`, `constraints*.txt`, `pyproject.toml`, `Pipfile`, `setup.py` (static AST inspection), `setup.cfg` | `poetry.lock`, `Pipfile.lock` |
| Node.js / npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` |

Parser support is implementation-dependent. If a file is discovered but cannot be parsed, the report should identify the limitation rather than silently treating it as successfully analysed.

---

## 🧪 Test plan and validation

The supplied `test_results.xlsx` defines **20 planned test cases**. The table below follows the workbook's Test Results sheet: test IDs, scenario, test data, and expected outcomes.

**Important:** the workbook currently records zero executions (Pass = 0, Fail = 0, Blocked = 0, Skipped = 0). Therefore, this README documents the expected test plan; it does not claim that all 20 workbook cases have passed. Record actual execution status in the spreadsheet after running each test.

### Test cases

| Test ID | Scenario / test | Test data | Expected result |
|---|---|---|---|
| `TC_CVE_001` | Exact vulnerable Python version in lockfile | CVE-2018-18074; manifest `requests = "^2.19"`; `poetry.lock` resolves `requests 2.19.1` | **Likely affected / High**; decision trail cites `poetry.lock` and affected range `< 2.20.0`. |
| `TC_CVE_002` | Exact fixed version at the boundary | CVE-2018-18074; `requirements.txt` contains `requests==2.20.0` | **Likely not affected / High**; version `2.20.0` is outside `< 2.20.0`. |
| `TC_CVE_003` | Affected package absent from direct dependencies | CVE-2018-18074; `requirements.txt` contains `flask==3.0.0`, but no `requests` | **Likely not affected / High**; report notes that transitive dependencies were not analysed. |
| `TC_CVE_004` | Constraint overlaps affected range | CVE-2018-18074; `requests>=2.18.0`, with no lockfile | **Potentially affected / Medium**; the constraint overlaps `< 2.20.0`. |
| `TC_CVE_005` | Package present but unpinned | CVE-2018-18074; `requirements.txt` contains `requests` | **Potentially affected / Low**; no version information is available. |
| `TC_CVE_006` | Version cannot be parsed | `requests @ git+https://github.com/psf/requests` | **Unable to determine / Low**; reason identifies the unparseable requirement. |
| `TC_CVE_007` | Malformed advisory URL | `https://example.com/not-a-cve` | Clear supported-source validation message; non-zero exit code; no traceback or report. |
| `TC_CVE_008` | Malformed GitHub repository URL | `https://gitlab.com/owner/repo` and `github.com/onlyowner` | Clear repository URL validation message; non-zero exit code; no traceback. |
| `TC_CVE_009` | Repository missing or private | Mocked GitHub 404 for a non-existent repository | “Repository not found or private” message; no crash; non-zero exit code. |
| `TC_CVE_010` | Unsupported ecosystem | Advisory for a Maven / Java package | **Unable to determine / Low**; reason identifies unsupported ecosystem. |
| `TC_CVE_011` | Advisory has a platform/configuration condition | Advisory condition (for example, Windows-only); exact vulnerable version in lockfile | Version-based outcome remains **Likely affected**; condition is shown as unverified and confidence is reduced from High to Medium. |
| `TC_CVE_012` | Conflicting version evidence across files | `requirements.txt`: `requests==2.19.1`; same-module `poetry.lock`: `requests 2.31.0` | Lockfile version is used; both file paths and conflict are recorded; confidence is reduced. |
| `TC_CVE_013` | Well-formed advisory URL, but CVE does not exist | NVD URL for `CVE-2099-99999` with mocked 404 / empty response | Clear advisory-not-found error or **Unable to determine / Low** with reason; no crash. |
| `TC_CVE_014` | GitHub API rate limit reached | Mocked HTTP 403, `X-RateLimit-Remaining: 0`, reset header present | Clear rate-limit message, reset time where available, and `GITHUB_TOKEN` guidance; no crash. |
| `TC_CVE_015` | Malformed Node `package.json` | Invalid JSON (missing closing brace) | Malformed file is skipped and recorded as a limitation; other files continue to be processed; no crash. |
| `TC_CVE_016` | Pre-release version boundary | `2.20.0rc1` compared with affected range `< 2.20.0` | Pre-release is reported inside the affected range. |
| `TC_CVE_017` | Numeric rather than lexical version ordering | Affected range `< 2.10.0`; compare `2.9.0` and `2.10.0` | `2.9.0` is inside the range; `2.10.0` is outside. |
| `TC_CVE_018` | Constraint excludes all vulnerable versions | `requests>=2.25.0` compared with affected range `< 2.20.0` | **Likely not affected / Medium**; assumption is documented. |
| `TC_CVE_019` | npm exact vulnerable version from lockfile | lodash affected `< 4.17.21`; `package.json` uses `^4.17.0`; lockfile resolves `4.17.15` | **Likely affected / High**. |
| `TC_CVE_020` | JSON and HTML report content | Assessment result fixture | JSON is valid and contains summary, advisory, evidence, reasoning trail and limitations; HTML contains corresponding sections and report links. |

### Run the automated test suite

From the project root with the virtual environment activated:

```powershell
pytest -v
```

Run a focused test module when investigating a failure:

```powershell
pytest -v tests/test_assessment.py
pytest -v tests/test_advisory.py
pytest -v tests/test_github.py
pytest -v tests/test_versions.py
pytest -v tests/test_reports.py
pytest -v tests/test_web.py
```

The exact test function names and markers in the current checkout determine which individual tests are selected. The Excel workbook's command snippets are the planned execution instructions and should be checked against the current test names before using `-k` filters.

### Test execution record

Update `test_results.xlsx` from real executions only:

- Preserve the planned test information in columns **A–G**.
- Fill execution details in columns **H–N**: Actual Result, Status, Executed By, Executed On, Build / Version, Defect / Bug, and Comments / Remarks.
- Use only the workbook's allowed status values: **Pass**, **Fail**, **Blocked**, or **Skipped**.
- For a re-test, add a new row using the same Test Case ID; do not overwrite the previous run.
- The final row for each Test Case ID should correspond to the exact commit submitted.

---

## 🧠 How the decision engine works

1. **Validate inputs** — verify the advisory and GitHub repository URLs.
2. **Retrieve advisory** — collect CVE identifiers/aliases, affected package, ecosystem, affected ranges, fixed versions, severity, references and conditions.
3. **Discover repository files** — list the repository tree and fetch supported manifests and lockfiles through the GitHub API.
4. **Group modules** — analyse dependency declarations per module/folder.
5. **Resolve dependency evidence** — prefer lockfile-resolved versions, then exact manifest pins, then version constraints.
6. **Compare versions** — use Python PEP 440 or npm semantic-version rules as appropriate.
7. **Inspect supporting evidence** — perform bounded source-code/import and configuration checks.
8. **Score the result** — combine package applicability, code-use evidence, configuration evidence, confidence and reasoning trace.
9. **Generate reports** — render machine-readable and human-readable results.

### Decision principles

| Evidence situation | Expected interpretation |
|---|---|
| Exact version inside affected range | Likely affected / High |
| Exact version outside affected range | Likely not affected / High |
| Constraint overlaps affected range | Potentially affected / Medium |
| Constraint excludes all affected versions | Likely not affected / Medium |
| Package present with no version | Potentially affected / Low |
| Version syntax cannot be parsed | Unable to determine / Low |
| Package absent from direct dependencies | Likely not affected, with transitive-dependency limitation |
| Ecosystem/package cannot be mapped | Unable to determine / Low |

### Evidence is kept separate

The report distinguishes four dimensions:

- **Package/version applicability**
- **Code-use evidence**
- **Configuration evidence**
- **Overall assessment**

A missing import match is not proof that a package is unused. Likewise, a package missing from direct dependencies does not prove it is absent from the transitive dependency graph.

---

## 📄 Reports and generated artefacts

An assessment can produce:

| Format | Purpose |
|---|---|
| JSON | Structured result for automation, integrations and further analysis |
| HTML | Detailed, navigable human-readable report |
| PDF | Shareable / printable report |

Reports include the assessment summary, advisory metadata, repository details, dependency evidence, code/configuration evidence, decision trace and limitations where available.

The `--out` option selects the CLI output directory. The web interface also provides report actions on the assessment result page and in History.

---

## ⚠️ Limitations

- **Transitive dependency analysis is not exhaustive.** A package absent from direct dependencies may still be introduced indirectly.
- Only **PyPI and npm** are supported for package-level version analysis.
- Repository inspection is bounded by GitHub API access, configured budgets and supported file parsers.
- Static source inspection is supporting evidence only; no import match does not establish non-use.
- Dynamic Python setup expressions are not executed.
- Environment markers, conditional dependencies, platform requirements and advisory preconditions may not be fully verifiable from repository metadata.
- Unsupported or malformed dependency files may be skipped and recorded in report limitations.
- Results represent the repository state and default-branch commit inspected at assessment time; later commits may change the result.
- CVE Sentinel is a relevance triage aid, not a replacement for a full Software Composition Analysis (SCA) platform, build-time dependency resolution, or security review.

---

## 🔐 Security and privacy notes

- Repository content is read through public APIs; it is not cloned or executed.
- No exploit code is run.
- API credentials should be supplied through environment variables or a local `.env` file.
- Never commit `.env`, tokens, or other secrets.
- Use public repositories for the supported remote analysis workflow.
- Treat results as evidence-based triage, not a guarantee of exploitability or safety.

---

## 📚 Project documentation

See the `docs/` directory for design and supporting project documentation. See `.env.example` for the environment variable template and `test_results.xlsx` for the detailed test plan and execution log.

---

<div align="center">

**CVE SENTINEL**  
*Remote static analysis. Explainable decisions. Evidence-led vulnerability triage.*

</div>
