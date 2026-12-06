# Security Policy

## Authorized Use Scope

VulnDrishti is designed strictly for **authorized web application security assessment and educational local-lab testing**. Do not use VulnDrishti against targets without explicit ownership or written authorization.

## Reporting a Vulnerability in VulnDrishti

If you discover a security vulnerability in VulnDrishti itself (such as scope bypass, SSRF, XSS in dashboard templates, CSRF bypass, path traversal, or secret leakage):

1. **Do not** open a public GitHub issue with exploit details.
2. Contact the maintainer (**BlackDragon05**) privately via GitHub Security Advisories or private message with:
   - Affected component and version
   - Steps to reproduce locally
   - Potential impact and suggested remediation
3. Please allow reasonable time to verify and patch before public disclosure.

## Built-In Safety Boundaries

- No destructive exploitation, brute force, DoS, or WAF evasion.
- All scanner HTTP traffic routes exclusively through `SafeHttpClient` + `ScopePolicy`.
- Secrets, cookies, auth headers, and API keys are automatically redacted from logs, evidence, and reports.
