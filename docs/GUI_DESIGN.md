# CVE Sentinel – Web GUI: Design & Architecture

Status: design only (nothing built yet) · Owner: Pratyush Raj · Part of: Graduate Coding Assessment, Problem 2

The GUI is **optional**. The CLI plus the tested engine is the submission. The GUI is built only after the engine passes its tests (see section 14), and it is dropped if it is not working in time.

---

## 1. Goals and non-goals

**Goals**

1. Let a person paste two URLs and get the same answer as the CLI, in a clear page.
2. Show the evidence and reasoning so a reviewer can trust (or challenge) the result.
3. Stay small enough that every line can be explained in the evaluation.
4. Be safe: it handles untrusted text (advisories, repository files) and talks to the internet.

**Non-goals** (deliberately left out)

* Logins, multiple users, hosting or deployment (it is a local tool).
* A JavaScript framework (React/Vue), a build step, WebSockets.
* A database (see decision D3).
* Any assessment logic inside the web layer.

---

## 2. Core rule

> **The web layer never contains assessment logic.** It reads the form, calls `pipeline.assess()`, saves the result, and shows it.

In the evaluation: "My UI is replaceable. The engine is tested on its own, and the CLI and the web page call the same function."

---

## 3. Architecture

```text
 Browser (HTML + CSS + tiny JS)
        |  HTTP, 127.0.0.1 only
        v
 +-----------------------------------------------+
 | web/app.py   FastAPI routes (thin)            |
 |  - security middleware (host, CSRF, headers)  |
 |  - input checks -> shared validators          |
 |  - error mapping -> friendly pages            |
 +----------------------+------------------------+
                        |  assess(advisory_url, repo_url, out_dir)
                        v
 +-----------------------------------------------+
 | cve_sentinel.pipeline.assess()   (the engine) |
 | advisory -> github -> parsers -> versions     |
 | -> evidence -> decision -> report_generator   |
 +----------------------+------------------------+
                        v
        reports/<id>.json   reports/<id>.html
                        ^
                        |  history page reads these files
```

**Same engine, two front doors**

```text
 Terminal -> cve_sentinel/__main__.py ----+
                                          +--> pipeline.assess()
 Browser  -> web/app.py ------------------+
```

**One source for report sections.** The CLI's standalone HTML report and the web result page both include the same Jinja partials (`cve_sentinel/templates/_sections.html`). The report layout is written once, so the two cannot drift apart.

---

## 4. Technology choices (and why)

| ID | Decision | Why | Alternative rejected |
|---|---|---|---|
| D1 | FastAPI + Jinja2 templates | Small, well documented, same Jinja2 as the HTML report | Flask (also fine); React/Vue (needs a build step, more to explain) |
| D2 | Plain `def` routes, not `async def` | `requests` is blocking; FastAPI runs `def` routes in a thread pool | `async def` with blocking calls would freeze the server |
| D3 | No database. Each run saves `reports/<id>.json` and `.html`; history lists those files | Zero extra code, nothing to migrate, easy to explain | SQLite table (works, but 40 more lines for no new capability) |
| D4 | Local CSS and system fonts, one small `app.js` | Works offline, no third-party requests, allows a strict Content-Security-Policy | Bootstrap/Google Fonts via CDN (extra network dependency and CSP holes) |
| D5 | Post/Redirect/Get: `POST /assess` answers `303` to `/results/<id>` | Refreshing a result page does not re-run the assessment | Rendering the result directly from the POST |
| D6 | Synchronous run with a loading state | Simplest correct behaviour; a run takes seconds to about a minute | Background job + polling (optional upgrade, section 14) |
| D7 | Bind to `127.0.0.1` | It is a personal tool; nothing on the network can reach it | `0.0.0.0` (exposes it) |
| D8 | Token only from the `GITHUB_TOKEN` environment variable | Secrets never travel through forms, pages or logs | A token field in the form |

---

## 5. Routes

| Route | Method | Purpose | Success | Failure |
|---|---|---|---|---|
| `/` | GET | Form page | 200 | – |
| `/assess` | POST | Validate, run `assess()`, save files | 303 to `/results/<id>` | 400 form with inline errors · 404/429/502 error page |
| `/results/{id}` | GET | Result page | 200 | 404 if id unknown or malformed |
| `/results/{id}/report.json` | GET | Download JSON report | 200, `attachment` | 404 |
| `/results/{id}/report.html` | GET | Download standalone HTML report | 200, `attachment` | 404 |
| `/history` | GET | Last 50 assessments | 200 | – |
| `/about` | GET | What the four outcomes and confidence levels mean | 200 | – |
| `/health` | GET | `{"status":"ok"}` for tests | 200 | – |

Rules for `{id}`: it must match `^[0-9a-f]{32}$` (a UUID4 in hex) before any file is touched. The id is looked up inside `reports/` only. There is no path from user text to a filesystem path.

---

## 6. Request flow (for the evaluation)

```text
1. GET /                   -> form page (CSRF token set in a cookie and a hidden field)
2. User submits            -> POST /assess  {advisory_url, repo_url, csrf_token}
3. Middleware              -> check Host, check CSRF token, limit body size
4. Route                   -> validators.parse_advisory_url / parse_repo_url
        invalid? -> re-render form with errors (HTTP 400), keep what was typed
5. Route                   -> acquire a slot (max 2 runs at once), call assess()
6. assess() runs           -> JSON + HTML files written to reports/<id>.*
7. Route                   -> 303 redirect to /results/<id>
8. GET /results/<id>       -> read reports/<id>.json -> render result page
9. Downloads / history     -> read files from reports/ by validated id
```

**Error mapping** (the same engine errors the CLI maps to exit codes):

| Engine error | CLI exit | Web response |
|---|---|---|
| `InvalidAdvisoryUrl` | 2 | 400, form re-shown, error under the advisory field |
| `InvalidRepoUrl` | 3 | 400, form re-shown, error under the repository field |
| `RepoNotFound` | 3 | 404 error page: "not found or private (public repositories only)" |
| `RateLimited` | 4 | 429 error page with the reset time and a hint to set `GITHUB_TOKEN` |
| `ServiceUnavailable` / timeout | 4 | 502 error page: "a service did not respond", with *Try again* |
| Any other exception | 1 | 500 generic page with a short request id; details only in the server log |

An *Unable to determine* outcome is **not** an error: it is a normal result page.

---

## 7. Pages and wireframes

Layout shared by every page: header (name + links *Assess · History · About*), `<main>`, footer (version + "Static analysis only. Not a replacement for a full SCA product.").

### 7.1 Home / form (`/`)

```text
+----------------------------------------------------------------------+
| CVE Sentinel                          Assess   History   About       |
+----------------------------------------------------------------------+
|                                                                      |
|  Does this CVE matter for this repository?                           |
|  Static check of direct Python (PyPI) and Node.js (npm) dependencies.|
|                                                                      |
|  CVE / advisory URL                                                  |
|  [ https://nvd.nist.gov/vuln/detail/CVE-2018-18074              ]    |
|  NVD or GitHub Advisory Database, e.g. .../CVE-YYYY-NNNN             |
|                                                                      |
|  GitHub repository URL                                               |
|  [ https://github.com/owner/repo                                ]    |
|  Public repositories only                                            |
|                                                                      |
|  [ Assess ]    [ Fill example ]                                      |
|                                                                      |
|  GitHub token: configured (5,000 requests/hour)                      |
|  Nothing is cloned or run. Only files needed are read via the API.   |
+----------------------------------------------------------------------+
```

* "Fill example" only fills the two fields (no result is promised).
* The token line shows only a yes/no status; the token itself is never rendered.
* Light client-side check (pattern) for quick feedback. The server is the authority.

### 7.2 Loading state (same page, after pressing Assess)

```text
+----------------------------------------------------------------------+
|  Assessing CVE-2018-18074 against owner/repo ...                     |
|                                                                      |
|  ( spinner )   Working... 00:14                                      |
|  Fetching advisory > Listing repository > Reading dependency files   |
|  > Comparing versions > Writing reports                              |
|                                                                      |
|  This usually takes 5 to 60 seconds. Please keep this page open.     |
+----------------------------------------------------------------------+
```

* The button is disabled on submit (no double runs). The status text uses `aria-live="polite"`.
* The step line is a plain description, not live progress (the run is synchronous). Live progress is the optional upgrade in section 14.

### 7.3 Result page (`/results/<id>`)

```text
+----------------------------------------------------------------------+
| CVE Sentinel                          Assess   History   About       |
+----------------------------------------------------------------------+
| CVE-2018-18074  .  owner/repo @ a1b2c3d  .  2026-12-11 14:32         |
|                                                                      |
| +------------------------------------------------------------------+ |
| | [!]  LIKELY AFFECTED                  Confidence: HIGH  [###]    | |
| | requests 2.19.1 (poetry.lock) is inside the affected range       | |
| | < 2.20.0. Fixed in 2.20.0.                                       | |
| +------------------------------------------------------------------+ |
|  Key limitations:                                                    |
|   - Transitive dependencies were not analysed.                       |
|   - Advisory conditions could not be verified.                       |
|                                                                      |
|  [Download JSON]  [Download HTML report]  [New assessment]           |
|                                                                      |
|  Jump to: Layers | Advisory | Repository | Reasoning | Limits | JSON  |
|                                                                      |
|  1. The four layers                                                  |
|  +----------------+ +----------------+ +--------------+ +-----------+|
|  | Package/version| | Code use       | | Configuration| | Overall   ||
|  | APPLICABLE     | | Import found   | | No evidence  | | Likely    ||
|  | 2.19.1 < 2.20.0| | src/app.py:3   | | inspected    | | affected  ||
|  +----------------+ +----------------+ +--------------+ +-----------+|
|                                                                      |
|  2. Advisory details   (id, title, package, ranges, fixed, CVSS,     |
|                         conditions, references)                      |
|  3. Repository evidence (module table + file links, see 7.4)         |
|  4. Reasoning trail     (numbered steps, see 7.5)                    |
|  5. Assumptions and limitations                                      |
|  6. Raw JSON            (collapsed <details>)                        |
+----------------------------------------------------------------------+
```

**Outcome banner design.** Colour is never the only signal. Each outcome has a colour, an icon shape and a text label:

| Outcome | Colour | Icon | Label |
|---|---|---|---|
| Likely affected | red | octagon with `!` | LIKELY AFFECTED |
| Potentially affected | amber | triangle with `!` | POTENTIALLY AFFECTED |
| Likely not affected | green | circle with check | LIKELY NOT AFFECTED |
| Unable to determine | grey | circle with `?` | UNABLE TO DETERMINE |

**Confidence pill.** Text "High / Medium / Low" plus a 3-segment meter. Screen readers get `aria-label="Confidence: Medium, 2 of 3"`.

### 7.4 Repository evidence section

```text
 Module            Ecosystem  Dependency  Declared     Resolved  Source file        Result
 ----------------  ---------  ----------  -----------  --------  -----------------  -------------------
 .                 PyPI       requests    ^2.19        2.19.1    poetry.lock (link) Likely affected
 services/worker   PyPI       requests    ==2.25.0     2.25.0    requirements.txt   Likely not affected

 > Show details for module "."   (<details> element)
     Version comparison : 2.19.1 is inside < 2.20.0
     Code evidence      : src/client.py line 3: "import requests"  (link)
     Config evidence    : none inspected
     Conflicts          : none
```

* Every file name is a link to the exact file at the exact commit (`https://github.com/<owner>/<repo>/blob/<sha>/<path>`), built from validated parts and URL-quoted.
* The table sits in a horizontally scrollable container so it works on small screens.
* Conflicts, if any, get their own highlighted block listing both files.

### 7.5 Reasoning trail section

```text
 1. Advisory CVE-2018-18074 maps to PyPI package "requests" (source: GitHub Advisory).
 2. Affected range: < 2.20.0. Fixed: 2.20.0.
 3. Found 3 supported files in 1 module: pyproject.toml, poetry.lock, ...
 4. requests is a direct dependency (pyproject.toml, constraint ^2.19).
 5. poetry.lock resolves requests to 2.19.1 (lockfile preferred over constraint).
 6. 2.19.1 < 2.20.0  ->  version is inside the affected range.
 7. Advisory conditions: none stated.
 8. Outcome: Likely affected. Confidence: High (exact version, decisive comparison).
```

Each step may list its evidence links. The trail is the same list that the JSON `reasoning_trail` holds.

### 7.6 Error page

```text
+----------------------------------------------------------------------+
|  Repository not found                                                |
|                                                                      |
|  We could not open https://github.com/owner/missing.                 |
|  It may not exist or it may be private. Only public repositories     |
|  are supported.                                                      |
|                                                                      |
|  [ Back to the form ]            Reference: 7f3a1c (for the log)     |
+----------------------------------------------------------------------+
```

Never a stack trace. Rate-limit pages show the reset time and the `GITHUB_TOKEN` hint.

### 7.7 History (`/history`) and About (`/about`)

```text
 When              CVE             Repository        Outcome              Conf.   Open
 ----------------  --------------  ----------------  -------------------  ------  ----
 2026-12-11 14:32  CVE-2018-18074  owner/repo        Likely affected      High    view
 2026-12-11 14:05  CVE-2021-23337  owner/other       Likely not affected  Medium  view
```

* Reads the summary block of the newest 50 JSON files; skips unreadable files and says how many were skipped.
* Empty state: "No assessments yet. Run one from the home page."
* `/about` explains the four outcomes, the three confidence levels and the limits (static analysis, direct dependencies only).

---

## 8. UI states checklist

| Screen | States that must be designed and tested |
|---|---|
| Form | initial · field errors (inline + summary at top, focus moved there) · submitting/disabled · token configured / not configured |
| Result | each of the 4 outcomes · each of 3 confidence levels · with conflicts · with several modules · with no code evidence · with errors[] present |
| Error | invalid input · repo not found · rate limit · service down · unexpected error |
| History | empty · populated · some files unreadable |

---

## 9. Security design

| Risk | Control |
|---|---|
| XSS from advisory text, repository file names, code snippets | Jinja2 autoescape on for all templates; no `|safe` filter anywhere; snippets are shown inside `<pre>` as text; a test injects `<script>` and checks it appears escaped |
| SSRF (server fetching an attacker-chosen URL) | Only the two validated formats are accepted (`nvd.nist.gov`, `github.com/advisories`, `github.com/<owner>/<repo>`). Service addresses are rebuilt from the parsed IDs; the user's URL is never fetched directly |
| CSRF (another website posting to `localhost:8000`) | Random token in a cookie + hidden field, compared on `POST /assess` (403 on mismatch); `SameSite=Strict` cookie |
| DNS rebinding / foreign Host header | Trusted-host check: only `127.0.0.1` and `localhost` |
| Path traversal | Result ids must match `^[0-9a-f]{32}$`; files are only read from `reports/` by id |
| Token leakage | Read only from the environment; never put in templates, JSON, logs or error pages |
| Clickjacking, sniffing, referrer leaks | Headers: `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |
| Malicious outbound links | External links use `rel="noopener noreferrer"`; only `https://github.com/...`, `https://nvd.nist.gov/...` and advisory reference URLs that start with `https://` |
| Resource abuse | Max 2 assessments at once (semaphore), input length limit (300 characters), request body size limit, per-request timeouts inherited from the engine |
| Error leakage | Global exception handler returns the generic page; detail goes to the server log only |
| Untrusted downloads | JSON/HTML downloads are sent as `attachment` with a fixed file name pattern |

No inline `<script>` or inline `style=` anywhere, so the strict CSP works.

---

## 10. Accessibility and usability

* Semantic landmarks (`header`, `nav`, `main`, `footer`), one `h1` per page, a "Skip to content" link.
* Every input has a visible `<label>`; help text linked with `aria-describedby`; errors with `role="alert"`.
* Works with the keyboard alone; visible focus outline; touch targets at least 44 px.
* Text contrast at least 4.5:1; outcomes use colour + icon + text.
* Layout works from 360 px wide; wide tables scroll inside their own container.
* `prefers-reduced-motion` turns off the spinner animation; a print stylesheet hides navigation and expands the `<details>`.
* The page works without JavaScript (JS only disables the button, shows the loading state, fills the example).

---

## 11. Folder structure (web additions only)

```text
web/
├── app.py                 # routes, middleware, error handlers (thin)
├── security.py            # CSRF token, trusted host, security headers
├── history.py             # read summaries from reports/*.json
├── templates/
│   ├── base.html          # layout, nav, skip link
│   ├── index.html         # form + loading state
│   ├── result.html        # extends base, includes shared report partials
│   ├── history.html
│   ├── about.html
│   └── error.html
└── static/
    ├── style.css
    └── app.js             # disable button, loading state, fill example (no inline JS)
cve_sentinel/templates/
├── report.html            # standalone report (CLI): includes _sections.html
└── _sections.html         # shared partials used by CLI report and web result page
tests/test_web.py
```

New dependencies (all free): `fastapi`, `uvicorn`, `python-multipart`. Jinja2 is already used.

Start command: `uvicorn web.app:app --host 127.0.0.1 --port 8000`

---

## 12. Test plan for the GUI (add to the test sheet as new rows)

Use `fastapi.testclient.TestClient` and mock `assess()` or the HTTP layer (no network).

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| TC_CVE_026 | Form page and health | GET `/` and GET `/health` | 200; two labelled inputs and an Assess button; `/health` returns `{"status":"ok"}` |
| TC_CVE_027 | Invalid input | POST `/assess` with advisory `https://example.com/x` | 400; inline message under the advisory field; typed values kept; no traceback; `assess()` not called |
| TC_CVE_028 | Valid mocked run | POST valid URLs with a valid CSRF token, `assess()` mocked to return a Likely-affected result | 303 to `/results/<id>`; result page shows the outcome, confidence, an evidence link to GitHub, and working JSON/HTML download links |
| TC_CVE_029 | Security checks | (a) advisory text containing `<script>`; (b) GET `/results/..%2Fsecret`; (c) POST without CSRF token; (d) request with `Host: evil.example`; (e) response headers | (a) escaped in HTML; (b) 404; (c) 403; (d) rejected; (e) CSP, nosniff and referrer headers present |
| TC_CVE_030 | History and error mapping | Create two results; mock `RepoNotFound` and `RateLimited` | History lists both newest first; errors show the friendly pages with status 404 and 429 (reset time shown) |

---

## 13. Definition of done (the GUI is "finished" only when all are true)

- [ ] All 8 routes work; `/assess` follows Post/Redirect/Get.
- [ ] Every outcome (4) and confidence level (3) renders correctly, with icon + text + colour.
- [ ] Every engine error maps to a friendly page; no stack trace is ever shown.
- [ ] The four layers (version, code use, configuration, overall) are shown separately.
- [ ] All evidence file names link to the exact commit on GitHub.
- [ ] Security controls in section 9 are implemented and tested (TC_CVE_029).
- [ ] No inline scripts or styles; CSP header present.
- [ ] Works on a 360 px wide screen and with keyboard only.
- [ ] `tests/test_web.py` passes together with the engine tests.
- [ ] README "Web interface" section matches the real start command; clean-folder test done for both CLI and web.

---

## 14. Build order and cut-off rule

1. **Prerequisite (gate):** the engine and CLI pass all their tests on a committed build. Do not start the GUI before this.
2. Shared partials: move report sections into `_sections.html` and check the CLI report still looks the same.
3. `web/security.py`, `web/app.py` with `/`, `/assess`, `/results/<id>`, downloads, error handlers.
4. Templates and CSS (form, result, error), then history and about.
5. `tests/test_web.py`, then add rows TC_CVE_026–030 to the test sheet from real runs.
6. README and DESIGN.md updates, clean-folder test.

Estimated effort: 3 to 4 hours once the engine is done.

**Cut-off:** if the GUI does not pass its tests with at least 5 hours left before the deadline, leave it out (revert or delete `web/`), remove README section 5 and the three GUI dependencies, and submit the CLI. A broken GUI costs more than no GUI.

**Optional upgrade (only with spare time):** run the assessment in a background thread, return a job id at once, and let the page poll `/jobs/<id>/status` for real step names ("Reading poetry.lock ..."). This needs `assess()` to accept a progress callback. Everything else stays the same.

---

## 15. Questions you should be able to answer

1. Why does the web layer contain no assessment logic? *(Replaceable UI; engine tested independently; CLI and web give identical results.)*
2. Why `def` routes and not `async def`? *(The `requests` library blocks; FastAPI runs `def` routes in a thread pool.)*
3. How is XSS prevented? *(Autoescape, no `|safe`, text-only snippets, strict CSP, a test with `<script>`.)*
4. How do you stop the server fetching arbitrary URLs? *(Strict URL parsing; addresses rebuilt from IDs.)*
5. Why no database? *(Files already hold the full record; history only needs a list.)*
6. What happens when GitHub rate-limits you mid-demo? *(429 page with reset time and the token hint; no stack trace.)*
7. Why Post/Redirect/Get? *(Refresh does not re-run the assessment; results have stable URLs.)*
