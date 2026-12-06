# VulnDrishti API Reference (`/api/v1`)

All endpoints except `/api/v1/health` require an authenticated session cookie. State-changing `POST`/`DELETE` requests require a valid `X-CSRFToken` header.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/health` | Unauthenticated liveness probe (`{"status": "ok"}`) |
| `GET` | `/api/v1/targets` | List registered targets |
| `POST` | `/api/v1/targets` | Register target (enforces URL normalization & SSRF checks) |
| `GET` | `/api/v1/scans` | List recent scans |
| `POST` | `/api/v1/scans` | Create & optionally start scan (enforces authorization checklist -> `403` if missing) |
| `GET` | `/api/v1/scans/<id>` | Poll live scan status, progress, pages crawled, requests sent |
| `POST` | `/api/v1/scans/<id>/cancel` | Cooperatively cancel queued/running scan |
| `DELETE` | `/api/v1/scans/<id>` | Delete scan and cascaded records |
| `GET` | `/api/v1/scans/<id>/export.json` | Export sanitized JSON assessment report |
| `GET` | `/api/v1/scans/<id>/export.html` | Export sanitized standalone HTML report |
| `GET` | `/api/v1/scans/<id>/export.pdf` | Export sanitized ReportLab PDF report |
| `GET` | `/api/v1/reports/download/<filename>` | Path-traversal-safe report artifact download |
| `GET` | `/api/v1/scans/compare?baseline=<id>&current=<id>` | Fingerprint diff (`new`, `resolved`, `recurring`) |
| `POST` | `/api/v1/findings/<id>/analysis` | Generate Gemini or offline rule-based explanation (read-only on finding status) |
| `POST` | `/api/v1/findings/<id>/review` | Operator manual validation status & false-positive update |
| `POST` | `/api/v1/integrations/<provider>/test` | Non-invasive connection check (`nvd`, `crtsh`, `virustotal`, `gemini`) |
| `POST` | `/api/v1/maintenance/retention` | Purge scans older than `DATA_RETENTION_DAYS` |

## External Integration Configuration

- **`crtsh`**: Public CT log service — **no API key exists or is required** (`CRTSH_ENABLED`).
- **`nvd`**: Optional `NVD_API_KEY` (`NVD_ENABLED`).
- **`virustotal`**: Required `VIRUSTOTAL_API_KEY` when `VIRUSTOTAL_ENABLED=true` (public API non-commercial terms apply).
- **`gemini`**: Required `GEMINI_API_KEY` when `GEMINI_ENABLED=true`; `GEMINI_MODEL` selects model (offline fallback always available).
