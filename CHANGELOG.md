# Changelog

All notable changes to VulnDrishti are documented in this file.

## [0.1.0] - 2026-12-06

### Added
- Flask application factory (`create_app`) with Pydantic runtime config validation and secret-redacting structured logging.
- SQLAlchemy / SQLite models (`User`, `Target`, `Scan`, `Endpoint`, `Finding`, `ScanEvent`, `IntegrationConfig`, `IntelligenceRecord`, `AIAnalysis`) with cascade rules and Alembic migrations.
- Server-enforced authorization gate and centralized `ScopePolicy` (URL/host normalization, odd IP rejection, DNS rebinding protection, private/metadata IP blocking, Local Lab allowlist, redirect revalidation).
- `SafeHttpClient` wrapping `httpx` with rate limits, concurrency caps, streaming response size caps, request/duration budgets, instability auto-pause, and cooperative cancellation.
- Scope-restricted BFS `ScopeRestrictedCrawler` with passive HTML, `robots.txt`, and `sitemap.xml` discovery.
- Passive checks (security headers, HTTP/TLS transport, cookies, disclosure/debug/cache, CORS & safe `OPTIONS`, WAF/CDN observation, technology fingerprinting).
- Opt-in Safe Active checks (SQLi error-signature + differential analysis, Reflected XSS context/encoding analysis + static DOM indicators, non-submitting CSRF inspection).
- Phase 7 additional safe modules (guided IDOR & 2-identity lab comparison, same-scope open redirect, session/auth/API inventory, SSRF/upload/traversal static/lab indicators, controlled ZAP & Nuclei adapters).
- Deterministic `FindingNormalizer`, SHA-256 fingerprinting, validation status guardrails, evidence sanitizer, and priority score model.
- Threat intelligence integrations: NIST NVD v2 (optional key), keyless `crt.sh` CT log candidate discovery (no API key required), and VirusTotal API v3 (`x-apikey`, non-commercial notice).
- AI explanation & executive summary service (`GeminiAIProvider` via `google-genai` SDK + `OfflineFallbackAIProvider`) with strict input scrubbing, prompt-injection defense, and Pydantic output validation.
- Sanitized HTML, JSON, and ReportLab PDF reports plus fingerprint-based scan comparison and full dark-theme responsive dashboard.
- Comprehensive unit, integration, and security test suite plus local isolated lab fixture (`scripts/local_lab_app.py`).
