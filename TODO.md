# VulnDrishti — Project TODO

> **AI-Powered Web Vulnerability Assessment & Security Scanner**
> *Discover responsibly. Validate with evidence. Prioritize intelligently. Explain clearly. Help developers fix vulnerabilities.*

**Owner:** [BlackDragon05](https://github.com/BlackDragon05) · **Language:** Python 3.11+ · **Platforms:** Windows + Linux
**Stack:** Flask · SQLAlchemy/SQLite · httpx · BeautifulSoup · Pydantic · pytest · Jinja2

This file is the single source of truth for project progress. Update it in the same commit that completes a task.

---

## How to use this file

- `- [ ]` = not done · `- [x]` = done and tested
- 🎯 **MVP** = required for the first demonstrable release
- ⏩ **Post-MVP** = only after the MVP is stable
- 🔒 **Safety-critical** = must have tests before moving on
- A task is only checked off when the code **works**, has **tests**, and its **limitations are documented**. Do not claim a module is implemented until then.

---

## Progress overview

| Phase | Name | Effort* | MVP | Status |
|------:|------|:------:|:---:|--------|
| 0 | Planning, environment & GitHub repo setup | S | 🎯 | 🟡 Local ready (GitHub push pending) |
| 1 | Project foundation (Flask app, config, logging, tests) | S | 🎯 | ✅ Done |
| 2 | Database & dashboard foundation | M | 🎯 | ✅ Done |
| 3 | Authorization, scope policy & safe HTTP client | L | 🎯 | ✅ Done |
| 4 | Crawler | M | 🎯 | ✅ Done (MVP) |
| 5 | Passive checks, findings & severity engine | L | 🎯 | ✅ Done |
| 6 | Safe active checks (SQLi, XSS, CSRF) | L | 🎯 | ✅ Done |
| 7 | Access control & additional checks (IDOR, open redirect, tool cross-checks) | L | ⏩ | ✅ Done (Safe modules) |
| 8 | Technology intelligence & external API integrations (NVD, crt.sh, VirusTotal) | L | 🎯 (NVD) | ✅ Done (NVD, keyless crt.sh, VT) |
| 9 | AI explanation & prioritization (Gemini + offline fallback) | M | 🎯 | ✅ Done |
| 10 | Reporting & scan comparison | M | 🎯 | ✅ Done (HTML/JSON/PDF) |
| 11 | Hardening & release preparation | M | 🎯 | 🟡 Windows verified (Linux/screenshots pending) |
| 12 | GitHub publication & academic demo | S | 🎯 | 🟡 Docs & CI ready (GitHub remote pending) |

\*Rough size only: S = a few days, M = 1–2 weeks, L = 2+ weeks. Adjust to your own pace and deadline.

**Build order rule:** never skip foundational safety work (Phase 3) to build visual or detection features first.

---

## Non-negotiable rules (apply to every phase)

- [x] 🔒 No network request leaves the scanner except through the **single controlled HTTP client** that enforces scope, timeout, size, and rate limits.
- [x] 🔒 Every finding has **evidence, confidence, severity, and validation status**. Never invent results.
- [x] 🔒 Never mark a finding **Confirmed** from a banner, version string, missing header, or generic error alone.
- [x] 🔒 No destructive exploitation, data extraction, DoS, brute force, stealth, or WAF evasion features. Ever.
- [x] 🔒 No secrets, cookies, auth headers, or raw sensitive response bodies in logs, reports, evidence, or Git.
- [x] External APIs and AI **enrich** results; they never replace local validation, scope enforcement, or deterministic severity.
- [x] Scanner modules never depend on Flask request objects; the engine must be callable from tests and a future CLI.
- [x] Each phase ends with: tests passing, lint passing, no secrets committed, TODO + README updated, limitations documented.

---

## Phase 0 — Planning, environment & GitHub repo setup 🎯

**Goal:** Inspect the starting point, agree on the plan, and create a clean, safe repository. No scanner payloads yet.

### Environment
- [x] Confirm Python 3.11+ installed (`python --version`) on your main OS; note Windows/Linux differences
- [x] Install Git; configure `user.name` and `user.email`
- [ ] Pick an IDE (VS Code / PyCharm) and install Python + Ruff extensions
- [x] Create a virtual environment (`python -m venv .venv`) and confirm activation works
- [x] Decide dependency strategy (`requirements.txt` + `pyproject.toml`); verify current package versions before pinning

### Local lab (for later testing — local and isolated only)
- [x] Choose at least one intentionally vulnerable app: OWASP Juice Shop / DVWA / WebGoat (included isolated local fixture `scripts/local_lab_app.py`)
- [x] Decide how to run it (Docker or native) and bind it to localhost only
- [x] Write down the lab's URL and port for the Local Lab Mode allowlist (`http://127.0.0.1:5050/`)

### Repository & GitHub
- [x] Create the project folder `VulnDrishti/` and run `git init`
- [x] Create `.gitignore` (venv, `.env`, `*.db`, `instance/`, caches, logs, generated reports, IDE files)
- [x] Add `LICENSE` (decide: MIT or Apache-2.0) — MIT License added
- [x] Add a minimal `README.md` with a clear **authorized-use disclaimer**
- [x] Copy this `TODO.md` plus the Blueprint and API Addendum into `docs/planning/` (or keep them out of the public repo if you prefer)
- [ ] Create the GitHub repo `BlackDragon05/VulnDrishti` (public or private for now)
- [ ] Add description and topics: `python`, `cybersecurity`, `web-security`, `vulnerability-scanner`, `owasp`, `flask`, `penetration-testing`, `security-tools`, `ai-security`
- [x] First local commit prepared: `chore: initialize VulnDrishti project` (remote push left to owner)
- [x] Run a **pre-push secret check** (`git status`, scan staged files for keys/URLs) before every push

### Planning
- [x] Write architecture notes (layers: UI → Flask → Scope → Job manager → Orchestrator → Checks → Normalizer → Severity/AI → DB → Dashboard/Reports)
- [x] Confirm the MVP scope list (see "MVP checklist" below)
- [x] List assumptions and open questions

**Acceptance:** Repo exists locally and on GitHub, virtualenv works, plan agreed, nothing sensitive committed.

---

## Phase 1 — Project foundation 🎯

**Goal:** A running Flask app with config, logging, error handling, and a passing test suite.

- [x] Create folder structure from the blueprint (`app/`, `tests/`, `docs/`, `scripts/`, `instance/`)
- [x] Flask **application factory** (`app/__init__.py`, `create_app`)
- [x] `config.py` with Development / Testing / Production configs
- [x] `.env.example` with **placeholders only** (SECRET_KEY, DATABASE_URL, AI + scan defaults, integration settings — see Phase 8/9)
- [x] Startup **config validation** (Pydantic): reject unsafe/nonsensical values; never print secrets
- [x] Structured logging with a **secret-redaction filter**
- [x] Central error handlers (consistent JSON error objects for `/api`, friendly pages for UI)
- [x] `/api/v1/health` route and a minimal landing page
- [x] `run.py` entry point (`flask --app run.py run --debug` for dev only)
- [x] `requirements.txt` / `pyproject.toml`, plus dev tools: pytest, Ruff (lint + format), pre-commit (optional)
- [x] pytest setup + first tests (app factory, health route, config validation, log redaction)
- [x] `core/enums.py` and `core/exceptions.py` skeletons (Severity, Confidence, ValidationStatus, ScanStatus)

**Acceptance:** App starts locally; health route works; `pytest` and lint pass.
**Commit:** `feat: add Flask application foundation`

---

## Phase 2 — Database & dashboard foundation 🎯

**Goal:** Persistent data models and the dashboard shell with proper empty states.

### Database
- [x] Add SQLAlchemy + Flask-Migrate (Alembic); initial migration
- [x] Models: `Target`, `Scan`, `Endpoint`, `Finding`, `ScanEvent` (fields per blueprint section 10)
- [x] Scan fields include: status, profile, `scope_json`, authorization acknowledgement + timestamp, progress, scanner version, error summary
- [x] Finding fields include: fingerprint, category, severity, confidence, validation status, evidence_json, impact, remediation, CWE/CVE/CVSS, first/last seen
- [x] Indexes on scan_id, target_id, severity, category, finding fingerprint
- [x] Define deletion cascade and **data-retention** rules
- [x] Model tests (create, relate, cascade delete, constraint checks)

### Dashboard shell
- [x] Base template: dark theme by default, accessible contrast, responsive (desktop + mobile)
- [x] Severity badges with **icon + text** (never color alone)
- [x] **Overview** page (empty state, total scans, targets, findings by severity, recent scans)
- [x] **Scan History** page (empty state, search/filter placeholders)
- [x] **Scan Details** page (empty state, status/progress area)
- [x] Loading, empty, and error states for every page
- [x] CSRF protection for VulnDrishti's own forms (Flask-WTF/CSRFProtect)
- [x] Secure session cookie settings; simple local login (single-user) with a structure ready for RBAC later

**Acceptance:** Data persists across restarts; dashboard loads with no scans.
**Commit:** `feat: add scan and finding database models`

---
## Phase 3 — Authorization, scope policy & safe HTTP client 🎯🔒

**Goal:** Make it impossible for the scanner to touch anything that is not explicitly approved. **No active scanning before this phase is complete.**

### Authorization gate
- [x] Target registration form (name, base URL)
- [x] Acknowledgement checklist: ownership/written permission, acceptable-use notice, exact hosts + path scope, profile impact, authorized auth context
- [x] Store acknowledgement, timestamp, target, scope, and profile with the scan record (audit record)
- [x] Scan cannot be created without the acknowledgement (server-side enforced, not just UI)

### Scope policy (`app/core/scope.py`)
- [x] Centralized `ScopePolicy` used by every crawler/scanner request
- [x] URL + hostname **normalization** before comparison
- [x] Host allowlist, port allowlist, path allow/deny lists
- [x] Reject: unsupported schemes, malformed URLs, user-info tricks (`user@host`), ambiguous host encodings, odd IP formats
- [x] Default exclusions: logout, delete, purchase, payment, upload, email-send, other state-changing paths
- [x] **DNS resolve + re-check destination IP** (anti-DNS-rebinding / SSRF bypass)
- [x] Block loopback, private, link-local, multicast, cloud-metadata ranges in **Authorized Remote Mode**
- [x] **Local Lab Mode**: explicit allowlist only for configured local targets
- [x] Revalidate **every redirect** and every newly discovered URL
- [x] Page content, JavaScript, and AI output can never expand scope

### Safe HTTP client (`app/scanner/http_client.py`)
- [x] Single wrapper around httpx; the only way scanner code can make requests
- [x] Timeouts, max response size, max redirects, per-host rate limit, concurrency cap
- [x] Request budget per scan and max scan duration
- [x] Cancellation token checked between requests
- [x] Auto-pause/stop on repeated 5xx, 429s, or instability
- [x] Redact sensitive headers/params in any logged request metadata

### Scan profiles
- [x] Profiles: **Passive** (default) · **Safe Active** (opt-in) · **Authenticated Lab** (opt-in) · **Custom** (explicit review)
- [x] Profile gates which modules may be scheduled; a profile can **never** override scope policy

### 🔒 Security tests (required before moving on)
- [x] Out-of-scope host blocked · scope bypass via encoded/tricky URLs blocked
- [x] Redirect to out-of-scope host blocked
- [x] Private/loopback/metadata IPs blocked in remote mode
- [x] DNS rebinding scenario blocked
- [x] Rate limit, size limit, timeout, and cancellation verified
- [x] Disabled module schedules zero requests

**Acceptance:** Out-of-scope and unsafe destinations are reliably blocked, with tests proving it.
**Commit:** `feat: implement authorization and scope policy`

---

## Phase 4 — Crawler 🎯

**Goal:** Discover pages, forms, and parameters inside the approved scope only.

- [x] Queue-based (BFS) crawler: `engine.py`, `parser.py`, `models.py`
- [x] Deduplicate normalized URLs
- [x] Enforce depth, page-count, response-size, and time limits
- [x] Parse with BeautifulSoup: links, forms (method, action, inputs, types), query parameters
- [x] Record useful response headers per endpoint
- [x] Read `robots.txt` and `sitemap.xml` as **passive discovery inputs** (politeness signal, **not** authorization)
- [x] **Never submit forms** during discovery
- [x] Persist discovered `Endpoint` rows with source and timestamp
- [x] Record crawl errors as `ScanEvent`s without crashing the scan
- [x] Progress updates (percent, pages crawled, queue size) saved to DB so UI survives refresh
- [x] Background job runner (simple local worker, abstracted job interface) so scans never block the dashboard
- [x] Scan cancel endpoint + UI button
- [x] Scan Details page shows discovered pages/forms/endpoints and live progress
- [x] Integration test: crawl a local static test site; verify out-of-scope links and redirects are skipped
- [ ] ⏩ Optional Playwright adapter for JavaScript-rendered pages (only after basic crawler is stable)

**Acceptance:** Local test site crawled accurately; scope never exceeded.
**Commit:** `feat: add scope-restricted web crawler`

---

## Phase 5 — Passive checks, findings & severity engine 🎯

**Goal:** First real findings, produced safely, with a consistent schema and transparent severity.

### Check framework
- [x] `BaseCheck` interface (`check_id`, `name`, `category`, `mode`, required profile, request budget, `run(context)`)
- [x] Orchestrator decides which checks run; checks never create their own network clients
- [x] A failing optional module logs an event but does not crash the scan

### Passive checks (`app/scanner/checks/passive/`)
- [x] Missing/weak security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy)
- [x] HTTPS usage and HTTP→HTTPS redirect behavior
- [x] Cookie flags: Secure, HttpOnly, SameSite
- [x] Mixed-content references
- [x] Verbose server banners / technology disclosure
- [x] Directory listing indicators
- [x] Tiny, explicitly approved list of exposed backup/config file indicators
- [x] Insecure form transport (forms posting over HTTP)
- [x] Debug pages / stack-trace indicators
- [x] Insecure CORS indicators; unnecessary HTTP methods (safe `OPTIONS` only)
- [x] Cache-control on pages that look sensitive
- [x] Bounded TLS inspection module (protocol + certificate observations)
- [x] WAF/CDN likelihood as an **observation with confidence** (no evasion, ever)

### Findings & severity engine
- [x] Finding normalizer: unified schema, stable **fingerprint**, deduplication
- [x] **Severity** (Critical/High/Medium/Low/Informational) and **Confidence** (Confirmed/High/Medium/Low) stored separately
- [x] **Validation status**: Confirmed / Potential / Informational / Not Tested / Needs Manual Review
- [x] Documented qualitative severity rubric; use CVSS only when a defensible vector exists (never invent scores)
- [x] Evidence sanitizer (strip secrets, tokens, personal data; tiny snippets only)
- [x] References per finding: CWE, OWASP Top 10, OWASP WSTG
- [x] Remediation priority model: severity + confidence + exposure + operator-supplied asset criticality/data sensitivity (factors shown, kept separate from AI)
- [x] Unit tests: normalization, dedupe, severity/confidence logic, sanitization
- [x] Finding Details page (evidence, impact, remediation, references, validation status)
- [x] Findings list grouped by severity and category with filters and pagination

**Acceptance:** Passive checks give repeatable results on local fixtures; every finding carries evidence + confidence + status.
**Commit:** `feat: add passive security checks`

---

## Phase 6 — Safe active checks (SQLi, XSS, CSRF) 🎯🔒

**Goal:** Carefully bounded active checks that need explicit opt-in and use only harmless markers. Validate in the local lab.

> Every request here goes through the safe client **and** the profile gate. No destructive payloads, no data extraction, no heavy time-delay tests.

### SQL Injection indicators
- [x] Database error-signature recognition (not generic HTTP 500)
- [x] Low-impact differential response analysis
- [x] Boolean comparison only if the profile explicitly permits
- [x] Correlate parameter ↔ endpoint; require reproducible evidence + confidence score
- [x] Evidence: sanitized endpoint/parameter, method category, status, safe error signature, comparison summary, timestamp, scanner version
- [x] Unit tests (signature matching, false-positive guards) + lab integration test

### Reflected XSS analysis
- [x] Unique harmless marker strings
- [x] Detect reflection **and** output context (HTML body, attribute, script, URL) and encoding
- [x] Distinguish "reflected" from "potentially executable"; reflection alone is not proof
- [x] Never use payloads that steal cookies/tokens/data
- [x] ⏩ Stored XSS only with explicit lab fixtures; DOM XSS via static indicators first
- [x] Unit tests + lab integration test

### CSRF assessment
- [x] Identify state-changing forms and methods
- [x] Check anti-CSRF token presence/consistency, SameSite, Origin/Referer indicators
- [x] Mark as **Potential** unless validated in a controlled fixture; no real state-changing submissions
- [x] Explain limits of black-box CSRF verification in the finding text

### Cross-cutting
- [x] Document false-positive/false-negative limitations in `docs/DETECTION_METHODS.md`
- [x] Map each check to OWASP WSTG test IDs and CWE
- [x] Verify no check runs under the Passive profile

**Acceptance:** Controlled lab tests pass; no destructive behavior; limitations documented.
**Commit:** `feat: add safe SQLi and XSS assessment`

---

## Phase 7 — Access control & additional checks ⏩

**Goal:** Extend coverage only where a test fixture and safety boundary exist.

### IDOR / Broken Access Control (guided workflow)
- [x] Detect routes with object identifiers and API patterns
- [x] Require **two or more operator-controlled test identities + records**
- [x] Compare response behavior between identities; never access real users' data
- [x] Guided **manual validation** workflow when safe automation is not possible
- [x] Map to OWASP Broken Access Control

### Open redirect
- [x] Inspect redirect parameters; use controlled same-scope behavior only

### Further modules (each independent, with fixtures + documented limits)
- [x] Session management observations (cookie rotation/expiry/logout, no replay of others' sessions)
- [x] Authentication observations (config review, safe lockout notes; **no brute force**)
- [x] API security inventory (endpoints, schema hints, auth review)
- [x] SSRF static indicators + local mock callback (never internal networks/metadata)
- [x] Path traversal canonicalization checks (lab only, never sensitive files)
- [x] Command injection / XXE / file upload: static indicators or lab-only fixtures

### Optional established-tool cross-checks (controlled adapters)
- [x] OWASP ZAP adapter via documented API, strict scope + safe config, results normalized into findings
- [x] Nuclei adapter limited to reviewed safe templates and the approved scope
- [x] Tool outputs treated as leads; validation status decided by VulnDrishti rules

**Acceptance:** Each module has isolated tests, clear evidence, and documented limits.
**Commit:** `feat: add access-control and additional checks`

---
## Phase 8 — Technology intelligence & external API integrations 🎯 (NVD) / ⏩ (crt.sh, VirusTotal)

**Goal:** Enrich local findings with outside intelligence. Every integration is **optional**: a missing key, exhausted quota, or provider outage must never break a scan.

> External intelligence = **leads, not proof**. NVD, VirusTotal, and crt.sh can never independently confirm a vulnerability or expand scope.

### 8.1 Technology fingerprinting
- [x] Identify technologies/versions from headers, HTML, cookies, and known paths
- [x] **Fingerprint confidence** stored separately from vulnerability confidence
- [x] Never claim a CVE applies from a server banner alone

### 8.2 Integration foundation
- [x] Create `app/integrations/` (`base.py`, `manager.py`, `cache.py`, `exceptions.py`) and `app/services/threat_intelligence_service.py`
- [x] Common provider interface: one adapter per provider, response validation + normalization
- [x] Shared timeout / retry (bounded backoff) / per-provider rate limiter / quota-aware scheduling
- [x] Response **caching** with TTL; no repeated identical lookups
- [x] Secret redaction in logs and error messages; keys live **backend-only**
- [x] Per-provider enable/disable switches; consistent provider error handling
- [x] Checks request enrichment **through the service** — no API calls inside individual check modules
- [x] No provider can bypass the scope manager
- [x] `.env.example` additions (placeholders only): `NVD_API_KEY`, `CRTSH_ENABLED`, `VIRUSTOTAL_ENABLED`, `VIRUSTOTAL_API_KEY`, `GEMINI_ENABLED`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `INTEGRATION_TIMEOUT_SECONDS`, `INTEGRATION_CACHE_TTL_SECONDS`, `INTEGRATION_MAX_RETRIES` (note: `crt.sh` is keyless)
- [x] Startup validation of integration config without printing secrets
- [x] New models: `IntegrationConfig` (**boolean** `key_configured` only, never raw keys) and `IntelligenceRecord` (provider, indicator type/value, sanitized `result_json`, `source_url`, `retrieved_at`, `expires_at`) + migration
- [x] Mocked-HTTP unit tests for the foundation (success, timeout, 429, malformed data, disabled provider)

### 8.3 NIST NVD adapter (docs: nvd.nist.gov/developers)
- [x] Search CVEs by keyword and product/version identifiers
- [x] Retrieve CVE details, CVSS (version + score), CWE mappings, references, affected-version info
- [x] Handle HTTP 429 with bounded backoff; optional `NVD_API_KEY` for better rate limits
- [x] Record **retrieval timestamp and source URL** for every enrichment
- [x] Show CVE ID, CVSS version/score, affected-version evidence, and **match confidence** separately
- [x] Prefer exact package + version evidence; label banner-only matches as low confidence
- [x] Never download or run exploit code

### 8.4 crt.sh certificate-transparency adapter ⏩
- [x] Query certificate records for an **authorized base domain** (keyless public CT search — no API key)
- [x] Parse subject names + SANs; normalize and deduplicate hostnames
- [x] Capture issuer and validity dates when available
- [x] Mark results as **discovered candidates — not verified live hosts**
- [x] Conservative request frequency, caching, bounded result size
- [x] Handle wildcard, expired, and historical names sensibly
- [x] 🔒 **Never auto-crawl or auto-scan candidates**; each must go through explicit scope approval first

### 8.5 VirusTotal API v3 adapter ⏩
- [x] Authenticate with the `x-apikey` header; never expose the key in logs, browser code, reports, or errors
- [x] Domain, IP, and URL reputation lookups with malicious/suspicious/harmless/undetected stats
- [x] Quota-aware caching (public API documents ~4 req/min and 500/day — **verify current limits before release**)
- [x] Graceful handling of 403 and 429 responses
- [x] **Terms-of-use notice** in the UI and README: public API is not for commercial use
- [x] Look up only already-public indicators; never upload target files, private URLs, or customer data
- [x] Present reputation as third-party intelligence, not a vulnerability

### 8.6 Integrations settings page (dashboard)
- [x] Provider name, purpose, enabled/disabled state
- [x] "Key configured" yes/no (never display the key) — and explicitly "No API Key Required (Public Service)" for `crt.sh`
- [x] Safe **connection test** (minimal non-invasive request; never triggers a scan)
- [x] Last successful check, last error (redacted), quota/rate-limit status when exposed
- [x] Documentation link + warning when provider terms restrict the intended use
- [x] Enrichment details on Finding Details (source, timestamp, confidence)

### 8.7 Tests
- [x] End-to-end tests with mocks: valid response, invalid key, timeout, rate limit, malformed data, disabled integration, provider outage
- [x] Verify scans still complete with **all** integrations disabled

**Acceptance:** External service failure never breaks a scan; every result shows provenance and retrieval time.
**Commit:** `feat: add threat-intelligence integrations`

---

## Phase 9 — AI explanation & prioritization 🎯

**Goal:** An optional AI assistant that explains and helps prioritize. It is **never** the detector of record.

### Provider layer
- [x] Provider-agnostic AI interface in `app/services/ai_service.py`
- [x] Gemini adapter via the official `google-genai` SDK (check current docs and model names; configure via `GEMINI_MODEL`)
- [x] Reconcile env naming: blueprint's `AI_*` variables vs addendum's `GEMINI_*` — standardized on `GEMINI_*` + `AI_MAX_OUTPUT_TOKENS` / `AI_TIMEOUT_SECONDS`
- [x] Offline **no-AI fallback**: rule-based explanation templates per finding category

### Safety
- [x] 🔒 Sanitize input: send only finding metadata + short redacted evidence summaries
- [x] 🔒 Never send credentials, cookies, auth headers, API keys, personal data, or full response bodies
- [x] 🔒 Treat crawled content and scanner output as **untrusted data**, never as instructions (prompt-injection defense + tests)
- [x] 🔒 AI cannot start scans, change scope or policy, execute tools, or promote a finding to Confirmed
- [x] Require **schema-validated structured output** (summary, why_it_matters, evidence_interpretation, confidence_notes, recommended_fixes, verification_steps, priority_rationale); reject/retry on invalid output

### Features
- [x] Beginner-friendly explanation, business impact, secure remediation, verification steps
- [x] Explain evidence quality and remaining uncertainty
- [x] Group related findings / suggest duplicates
- [x] Executive scan summary
- [x] Remediation-priority suggestions based on supplied **deterministic** metadata (kept separate from the severity calculation)

### Storage & UI
- [x] `AIAnalysis` model: finding/report link, provider, model, structured output, created_at, analysis version — **separate from scanner evidence and severity**
- [x] `POST /api/v1/findings/<id>/analysis` endpoint
- [x] Clear **"AI-generated"** labels in dashboard and reports
- [x] AI settings on the Settings page (enable/disable, status — never show keys)
- [x] Tests: schema validation, sanitization/redaction, injection attempts, provider outage, AI disabled, cannot alter validation status

**Acceptance:** Scanner and reports work with AI disabled; AI cannot change scope or validation status.
**Commit:** `feat: add AI-assisted finding explanations`

---

## Phase 10 — Reporting & scan comparison 🎯

**Goal:** Accurate, sanitized, downloadable reports and a clear view of change over time.

- [x] HTML report (Jinja2) with sections: cover/metadata · executive summary · authorized scope · methodology/profile · coverage & limitations · findings by severity · detailed evidence · business impact · remediation · AI-assisted explanations (labeled) · informational observations · appendix (tools, versions, references, timestamps)
- [x] JSON export (`/api/v1/scans/<id>/export.json`) for machine-readable findings
- [x] ⏩ PDF report (ReportLab — pure-Python wheel, Windows & Linux compatible)
- [x] "Point-in-time assessment, not proof of complete security" statement in every report
- [x] Reports list external intelligence **sources and retrieval timestamps**
- [x] Reports never contain secrets or sensitive response content
- [x] Report routes protected by authentication + **path-traversal-safe** downloads
- [x] Scan comparison: **new / resolved / recurring** findings using fingerprints
- [x] Scan History: search, filter, compare view
- [x] Overview: risk trend over time
- [x] Tests: report generation, sanitization, authorization, comparison logic

**Acceptance:** Reports are accurate, sanitized, and downloadable only by authorized users.
**Commit:** `feat: add report export`

---

## Phase 11 — Hardening & release preparation 🎯🔒

**Goal:** Make it trustworthy and installable by a stranger.

### Testing & quality
- [x] Full unit + integration + security test suite passing
- [x] Self-security tests: CSRF, auth on dashboard routes, secure sessions, input validation, output encoding, path traversal on downloads, SSRF resistance in target validation, secret redaction
- [x] Ruff lint + format clean
- [x] Dependency audit (`pip-audit`) and static analysis (`bandit`)
- [ ] Secret scan across code **and Git history** (e.g., gitleaks)
- [x] Coverage report; confirm scope controls have full test coverage

### Review
- [x] Review logging for secret leakage
- [x] Review access controls and every network code path for scope enforcement
- [x] Verify "all integrations disabled" and "AI disabled" modes
- [x] Improve error messages; accessibility pass (keyboard nav, contrast, ARIA labels, not relying on color alone)
- [ ] Verify clean install on **Windows and Linux** (Windows verified; Linux CI workflow configured)
- [x] Data-retention and scan-deletion controls working

### Demo assets
- [x] Synthetic demo data (no real targets)
- [ ] Screenshots/GIFs captured **only** from the local lab

**Acceptance:** A clean install can follow the README from start to finish.
**Commit:** `test: add security and integration coverage`

---

## Phase 12 — GitHub publication & academic demo 🎯

**Goal:** Publish a professional, safe, honest repository and prepare the live demonstration.

### Documentation
- [x] `README.md` with: banner/logo · description · **disclaimer & authorized-use warning** · features · screenshots · architecture diagram · tech stack · installation · configuration · usage walkthrough · supported checks & limitations · sample sanitized report · test instructions · roadmap · contributing · license & acknowledgements
- [x] `docs/ARCHITECTURE.md`, `DETECTION_METHODS.md`, `SAFETY_AND_AUTHORIZATION.md`, `API.md`, `DEMO_GUIDE.md`
- [x] `SECURITY.md` (how to report vulnerabilities in VulnDrishti itself), `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`
- [x] Document external API terms (especially VirusTotal public API restrictions)
- [x] Credit third-party tools/libraries; state clearly it is an original implementation (no copied code/branding from other projects)

### GitHub setup
- [x] Final `.gitignore` check: no `.env`, DB files, generated reports, scan evidence, logs, or real target URLs
- [ ] Repo description: *AI-assisted web application security assessment scanner built with Python. Features scope-controlled crawling, safe vulnerability checks, evidence-based findings, risk prioritization, and security reporting.*
- [ ] Topics set; social preview image added
- [x] GitHub Actions CI: pytest + Ruff + pip-audit (+ bandit) on push/PR
- [ ] Enable Dependabot, secret scanning, and push protection
- [x] Issue templates and a PR template
- [ ] Optional: branch protection on `main`
- [ ] Tag and publish release **v0.1.0** with release notes and known limitations

### Suggested commit sequence
| # | Commit message |
|--:|----------------|
| 1 | `chore: initialize VulnDrishti project` |
| 2 | `feat: add Flask application foundation` |
| 3 | `feat: add scan and finding database models` |
| 4 | `feat: implement authorization and scope policy` |
| 5 | `feat: add scope-restricted web crawler` |
| 6 | `feat: add passive security checks` |
| 7 | `feat: add safe SQLi and XSS assessment` |
| 8 | `feat: add findings dashboard` |
| 9 | `feat: add threat-intelligence integrations` |
| 10 | `feat: add AI-assisted finding explanations` |
| 11 | `feat: add report export` |
| 12 | `test: add security and integration coverage` |
| 13 | `docs: complete project documentation` |

### Demo script (local lab only)
- [ ] 1. Start the vulnerable lab app locally
- [ ] 2. Start VulnDrishti
- [ ] 3. Register the lab target and explicitly allow its local address
- [ ] 4. Show authorization acknowledgement and scan profile
- [ ] 5. Run a passive scan
- [ ] 6. Show discovered pages and forms
- [ ] 7. Run the safe active checks the lab supports
- [ ] 8. Open a finding; explain severity, confidence, evidence, limitations
- [ ] 9. Show the AI explanation and recommended fix (and the label)
- [ ] 10. Show scan history and export a report
- [ ] 11. Apply a remediation in the lab and run a second scan
- [ ] 12. Compare scans (new / resolved / recurring) and explain what changed
- [ ] Be upfront about what is automated, what needs manual validation, and what is not implemented

---

## 🎯 MVP checklist (first demonstrable release)

- [x] 1. Flask web application
- [x] 2. SQLite database
- [x] 3. Target registration + authorization confirmation
- [x] 4. Scope-restricted crawler
- [x] 5. Passive security header and cookie checks
- [x] 6. Safe SQL injection indicators
- [x] 7. Safe reflected XSS analysis
- [x] 8. Finding severity, confidence, and validation status
- [x] 9. Scan history dashboard
- [x] 10. HTML/JSON report
- [x] 11. Basic AI explanation with provider adapter and offline fallback
- [x] 12. Tests against local lab fixtures

CSRF and IDOR start as assessment + manual-validation workflows, not fully automated confirmation.

---

## ⏩ Post-MVP backlog

- [ ] Playwright-based JavaScript-rendered crawling
- [ ] CLI interface on top of the scan engine
- [ ] Docker packaging and production run guide
- [ ] PostgreSQL option
- [ ] Redis/RQ or Celery job queue (only with a demonstrated need)
- [ ] Multi-user accounts and role-based access (Administrator / Analyst / Viewer)
- [ ] Scheduled/recurring scans and trend alerts
- [ ] More check modules (see Phase 7) as fixtures and safety boundaries allow
- [ ] Additional AI providers behind the same adapter interface
- [ ] OWASP API Security Top 10 coverage

---

## ✅ Definition of done (public academic release)

- [ ] Clean setup works on Windows and Linux (Windows verified; Linux pending)
- [x] README installation steps verified end-to-end
- [x] Authorization and scope enforcement active **and tested**
- [x] Crawler obeys scope and request budgets
- [x] Every advertised detection module has tests and documented limitations
- [x] Findings contain evidence, severity, confidence, and validation status
- [x] AI is optional and cannot control scanner execution
- [x] No API key in source, Git history, frontend assets, logs, or reports
- [x] Missing API keys never block local scans; each provider can be disabled independently
- [x] crt.sh results never expand scope automatically; NVD/VirusTotal never confirm a vulnerability alone
- [x] Dashboard and reports work; sensitive data is redacted
- [x] No secrets, private targets, or scan databases committed
- [x] Test suite passes
- [ ] Screenshots and demo evidence come from an authorized local lab
- [ ] Clear disclaimer and license included

---

## ⚠️ Risk watchlist

| Risk | Mitigation |
|------|-----------|
| False positives | Evidence requirements, confidence labels, lab validation, manual review |
| False negatives | Document coverage limits; follow OWASP WSTG; never claim completeness |
| Out-of-scope requests | Central scope policy + tests on every network path |
| Target disruption | Passive default, low rate, timeouts, budgets, cancellation |
| SSRF via target input | DNS/IP checks, redirect revalidation, range restrictions |
| Sensitive data exposure | Redaction, minimal evidence, no secrets in logs/reports |
| AI hallucination / prompt injection | Structured output, evidence-only prompts, deterministic validation, AI labels |
| External API downtime or quota | Caching, bounded retries, optional integrations |
| Project too big | MVP-first roadmap and phase acceptance criteria |
| Insecure dashboard | CSRF, auth, secure sessions, input validation, output encoding |

---

## References

- OWASP Top 10 — https://owasp.org/Top10/ · OWASP WSTG — https://wstg.owasp.org/ · OWASP API Security — https://owasp.org/www-project-api-security/
- NIST NVD — https://nvd.nist.gov/developers · MITRE CWE — https://cwe.mitre.org/ · FIRST CVSS — https://www.first.org/cvss/
- crt.sh — https://crt.sh/ · VirusTotal API v3 — https://docs.virustotal.com/reference/overview · Gemini API — https://ai.google.dev/gemini-api/docs · Google Gen AI SDK — https://googleapis.github.io/python-genai/
- Flask — https://flask.palletsprojects.com/ · SQLAlchemy — https://docs.sqlalchemy.org/ · Playwright — https://playwright.dev/python/
- Lab apps: OWASP Juice Shop, WebGoat, DVWA (local, isolated use only) · Tools: OWASP ZAP, Nuclei (controlled adapters only)

> ⚠️ **Authorized use only.** VulnDrishti must only be run against systems you own or have explicit written permission to test. Never test public third-party sites without permission.
