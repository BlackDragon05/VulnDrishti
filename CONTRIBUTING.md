# Contributing to VulnDrishti

Thank you for contributing to VulnDrishti! Please read and follow these project rules before submitting a pull request:

1. **Non-Negotiable Safety Rules:**
   - Every network request in scanner modules must go through `app/scanner/http_client.py` (`SafeHttpClient`).
   - Never add destructive payloads, data exfiltration, brute forcing, DoS, or WAF evasion.
   - Never mark a finding `confirmed` from a banner, version string, missing header, or generic HTTP 500 error alone.
   - Never log or commit API keys, `.env`, database files, cookies, or real third-party target scan outputs.
2. **Code & Verification Standards:**
   - All new checks require unit/integration tests and documented false-positive/false-negative limits in `docs/DETECTION_METHODS.md`.
   - Ensure `pytest`, `ruff check`, and `bandit -r app` pass locally before opening a PR.
3. **Pull Request Workflow:**
   - Fork and branch from `main`.
   - Update `TODO.md` and relevant `docs/` if behavior or checks change.
   - Fill out `.github/PULL_REQUEST_TEMPLATE.md`.
