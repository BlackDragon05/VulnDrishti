# VulnDrishti

> **AI-Powered Web Vulnerability Assessment & Security Scanner**
> *Discover responsibly. Validate with evidence. Prioritize intelligently. Explain clearly. Help developers fix vulnerabilities.*

> ⚠️ **AUTHORIZED USE ONLY.** VulnDrishti must be run **exclusively** against web applications you own or have explicit written authorization to test. Never run active scans against public third-party sites without permission. Automated scanning is a **point-in-time assessment, not proof of complete security**.

---

## Key Features

- **Mandatory Authorization Gate (Server-Enforced):** Scans cannot be created or queued without an explicit operator acknowledgement checklist stored as an audit record.
- **Strict Scope & SSRF Protection (`ScopePolicy`):** URL/hostname normalization, port allowlists, path allow/deny lists (excluding `/logout`, `/delete`, `/payment`, `/upload` by default), odd/obfuscated IP blocking, DNS resolution + anti-DNS-rebinding IP checks, private/loopback/metadata range blocking in Authorized Remote Mode, explicit allowlist-only Local Lab Mode, and redirect hop revalidation.
- **Single Controlled HTTP Client (`SafeHttpClient`):** Every crawler and active check routes through one `httpx` wrapper enforcing timeouts, streaming max response size, per-host rate limits, concurrency caps, scan request/duration budgets, cooperative cancellation, and auto-pause on repeated 429/5xx instability.
- **Scope-Restricted BFS Crawler:** BeautifulSoup discovery of links, query parameters, and form metadata without ever submitting forms; passive `robots.txt` and `sitemap.xml` discovery.
- **Evidence-Based Passive, Active & Additional Modules:**
  - *Passive:* Security headers (CSP, HSTS, XCTO, XFO/frame-ancestors, Referrer-Policy, Permissions-Policy), HTTP→HTTPS transport & bounded TLS inspection, cookie attribute checks (`Secure`, `HttpOnly`, `SameSite`), disclosure/debug/directory listing/cache checks, CORS & safe `OPTIONS` methods, WAF/CDN observation (no evasion), and technology fingerprinting.
  - *Safe Active (Opt-in):* Non-destructive SQLi error-signature + differential analysis (with generic-500 false-positive guards), reflected XSS output-context & encoding analysis (separating reflection from executability) + static DOM hints, and non-submitting CSRF defense inspection.
  - *Additional Safe Modules (Phase 7):* Guided IDOR & 2-identity lab comparison, same-scope open redirect probing, session/auth/API inventory observations, static SSRF/upload/command surface indicators, and controlled OWASP ZAP / safe-template Nuclei adapters.
- **Deterministic Findings & Priority Engine:** Stable SHA-256 fingerprints, deduplication, strict separation of **Severity**, **Confidence**, and **Validation Status**, automatic secret/evidence sanitization, CWE/OWASP Top 10/WSTG mappings, and transparent priority scoring.
- **Optional Threat Intelligence Integrations:**
  - **NIST NVD API v2:** Optional `NVD_API_KEY` (works without a key at public rate limits) with match confidence separated from banners.
  - **crt.sh Certificate Transparency:** **No API key required** (crt.sh is a public keyless service and does not provide API keys); discovered subdomains are tagged strictly as unverified candidates and never auto-scanned.
  - **VirusTotal API v3:** Optional `VIRUSTOTAL_API_KEY` (`x-apikey` header, public indicators only, non-commercial public API terms notice).
  - *Fault isolation:* Disabling all integrations or experiencing API outages/rate limits never blocks local scans.
- **Optional AI Assistant + Offline Fallback:** Google Gemini (`google-genai` SDK) or deterministic offline rule-based templates producing schema-validated explanations labeled **AI-generated** / **Rule-based Assistant**. AI receives sanitized evidence only, defends against prompt injection, and cannot start scans, alter scope, or promote findings to `Confirmed`.
- **Sanitized Reporting & Scan Comparison:** Downloadable HTML, JSON, and pure-Python ReportLab PDF reports plus fingerprint-based scan comparison (`New` / `Resolved` / `Recurring`).

---

## Architecture Overview

```text
Dashboard / API (Flask + Jinja2 + CSRFProtect + Auth)
        │
        ▼
ScanService & Server-Side Authorization Gate
        │
        ▼
JobRunner ──► ScanOrchestrator (Flask-independent)
                 ├── ScopePolicy (URL norm, DNS/IP check, Local Lab allowlist)
                 ├── SafeHttpClient (single httpx egress: rate, budget, size, cancel)
                 ├── ScopeRestrictedCrawler (BFS + BeautifulSoup; no form submit)
                 ├── Passive / Safe Active / Additional Check Modules
                 ├── FindingNormalizer & Deterministic Severity/Priority Engine
                 ├── ThreatIntelligenceService (NVD, keyless crt.sh, VirusTotal)
                 └── AIService (Gemini SDK + Offline Fallback; read-only metadata)
        │
        ▼
SQLAlchemy / SQLite ──► HTML / JSON / PDF Reports & Comparison
```

---

## Tech Stack

- **Backend:** Python 3.11+ (tested on Python 3.12), Flask 3.1, SQLAlchemy 2.0, Flask-Migrate, Flask-WTF (`CSRFProtect`), Pydantic 2.10
- **HTTP & Parsing:** `httpx`, `beautifulsoup4`
- **Reports:** Jinja2 HTML, JSON, ReportLab PDF
- **AI (Optional):** `google-genai` SDK + offline rule-based engine
- **Testing & Quality:** `pytest`, `pytest-cov`, `ruff`, `bandit`, `pip-audit`

---

## Installation (Windows & Linux)

### 1. Clone and create virtual environment

```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env` and set strong local credentials:

```powershell
Copy-Item .env.example .env
```

> **Note on API Keys & `crt.sh`:**
> - **crt.sh:** Does **not** provide or require an API key (`CRTSH_ENABLED=true` only).
> - **NIST NVD:** `NVD_API_KEY` is **optional** (works without a key at public rate limits).
> - **VirusTotal v3:** Requires `VIRUSTOTAL_API_KEY` when enabled (public API is non-commercial use only).
> - **Gemini AI:** Requires `GEMINI_API_KEY` when `GEMINI_ENABLED=true`; otherwise VulnDrishti uses its built-in offline explanation templates.

### 3. Run database migrations & start the dashboard

```powershell
flask --app run.py db upgrade
flask --app run.py run --host 127.0.0.1 --port 5000
```

*(Tables are also initialized safely on first startup if running SQLite locally.)*

---

## Deploying to Vercel

VulnDrishti includes [vercel.json](vercel.json) and [api/index.py](api/index.py) for Vercel Python deployments:

1. Push this repository to GitHub (`.env` and `instance/` are gitignored and never pushed).
2. In **Vercel → Add New Project**, import your GitHub repository.
3. Add Environment Variables in **Vercel Project Settings** (never commit secrets to Git):
   - `FLASK_ENV=production`
   - `SECRET_KEY=<random 32+ char string>`
   - `ADMIN_USERNAME=admin`
   - `ADMIN_PASSWORD=<strong admin password>` (or `ADMIN_PASSWORD_HASH`)
   - Optional integrations: `NVD_ENABLED`, `NVD_API_KEY`, `CRTSH_ENABLED`, `VIRUSTOTAL_ENABLED`, `VIRUSTOTAL_API_KEY`, `GEMINI_ENABLED`, `GEMINI_API_KEY`, `GEMINI_MODEL`
   - Optional persistent DB: `DATABASE_URL=postgresql://...` (without an external database, Vercel uses ephemeral `/tmp` SQLite which resets on cold starts, and `LOCAL_LAB_MODE` defaults to `false`).
4. Deploy!

---

## Local Lab Walkthrough (Safe Testing)

1. Start the intentionally vulnerable local-only lab fixture in a separate terminal:
   ```powershell
   python scripts/local_lab_app.py
   ```
   This binds strictly to `http://127.0.0.1:5050/`.
2. Sign in to VulnDrishti (`http://127.0.0.1:5000/login`).
3. Go to **Targets & Scan**, register `http://127.0.0.1:5050/` under **Local Lab Mode**, review and check the **Authorization Checklist**, and launch a **Passive** or **Safe Active** scan.
4. Inspect discovered endpoints, findings, evidence, AI/rule-based explanations, and download HTML, JSON, or PDF reports.

---

## Running Tests & Security Quality Checks

```powershell
pytest -v --cov=app
ruff check app tests scripts run.py
bandit -r app
```

---

## Supported Checks & Limitations

See [docs/DETECTION_METHODS.md](docs/DETECTION_METHODS.md) and [docs/SAFETY_AND_AUTHORIZATION.md](docs/SAFETY_AND_AUTHORIZATION.md) for detailed coverage, false-positive/false-negative boundaries, and external API terms.

---

## Project Originality & Acknowledgements

VulnDrishti is an original academic security engineering implementation built using open-source libraries (`Flask`, `SQLAlchemy`, `httpx`, `BeautifulSoup`, `Pydantic`, `ReportLab`, `google-genai`, `pytest`). When optional cross-check adapters (OWASP ZAP or Nuclei) are configured, outputs are strictly treated as unverified leads subject to VulnDrishti's validation rules.

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Authors

| Name | Role | GitHub |
| --- | --- | --- |
| Anand Soni | Lead Developer | [@BlackDragon05](https://github.com/BlackDragon05) |
| Disha Soni | Co-Developer & Researcher | — |
