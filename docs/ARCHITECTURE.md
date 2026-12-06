# VulnDrishti Architecture

## Layer Responsibilities

1. **Presentation Layer (`app/templates/`, `app/static/`, `app/routes/dashboard.py`, `app/routes/auth.py`):**
   - Server-rendered Jinja2 dark-theme dashboard with icon+text severity badges, CSRF protection (`Flask-WTF`), local login + RBAC role structure, and strict Content-Security-Policy headers.
2. **Versioned API Layer (`app/routes/api.py`):**
   - `/api/v1/*` JSON endpoints with consistent error objects, input validation, path-traversal-safe downloads (`safe_join_path`), and server-side authorization enforcement.
3. **Service & Job Layer (`app/services/`, `app/scanner/jobs.py`):**
   - `ScanService`: Target SSRF validation, mandatory authorization audit gate, background dispatch via abstract `JobRunner` (`LocalThreadJobRunner`), cooperative cancellation, and retention purge.
   - `ThreatIntelligenceService`: Coordinates NVD, keyless `crt.sh`, and VirusTotal lookups without ever allowing checks to make direct external calls or modify scope.
   - `AIService`: Provider-agnostic explanation & summary engine (`GeminiAIProvider` + `OfflineFallbackAIProvider`) with input scrubbing, prompt-injection neutralization, and Pydantic output validation.
   - `ReportService`: Generates sanitized HTML, JSON, and ReportLab PDF reports and compares scans via SHA-256 finding fingerprints.
4. **Core Security & Scope Layer (`app/core/`):**
   - `ScopePolicy`: Immutable per-scan URL/host/port/path policy, odd-IP rejection, anti-DNS-rebinding IP checks, Remote vs Local Lab enforcement.
   - `SecretRedactionFilter` & `sanitize_evidence`: Redacts credentials, tokens, cookies, and API keys across logs, evidence JSON, AI inputs, and reports.
5. **Scanner Engine (`app/scanner/`, Flask-Independent):**
   - `SafeHttpClient`: The **single** network egress wrapper around `httpx`, enforcing scope & redirect revalidation, rate limits, concurrency caps, streaming max response size, budgets, instability auto-pause, and cancellation.
   - `ScopeRestrictedCrawler`: BFS discovery with passive `robots.txt`/`sitemap.xml` parsing and non-submitting BeautifulSoup form extraction.
   - `checks/passive/`, `checks/active/`, `checks/additional/`: Profile-gated modules emitting `RawFinding` records.
   - `FindingNormalizer` & `severity.py`: Deduplication, SHA-256 fingerprinting, validation guardrails, CWE/OWASP references, and deterministic priority scoring.
6. **Persistence Layer (`app/models/`, SQLAlchemy/SQLite + Alembic):**
   - `User`, `Target`, `Scan`, `Endpoint`, `Finding`, `ScanEvent`, `IntegrationConfig` (boolean `key_configured` only, never raw keys), `IntelligenceRecord`, `AIAnalysis`.
