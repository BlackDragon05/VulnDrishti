# Detection Methods, Validation Rubric & Limitations

## 1. Validation Status & Confidence Guardrails

VulnDrishti strictly separates **Severity** (impact if real), **Confidence** (technical evidence strength), and **Validation Status** (`confirmed`, `potential`, `informational`, `not_tested`, `needs_manual_review`).

**Hard Guardrails:**
- Never mark a finding `confirmed` from a server/technology banner, version string, missing HTTP header, or generic HTTP 500 error alone.
- External threat intelligence (`NVD`, `crt.sh`, `VirusTotal`) and third-party cross-checks (`OWASP ZAP`, `Nuclei`) are strictly **leads**, never proof.
- AI outputs cannot alter `validation_status`, `severity`, or `ScopePolicy`.

## 2. Supported Checks & OWASP Mapping

| Module | Mode / Profile | CWE | OWASP Top 10 / WSTG | False-Positive & False-Negative Limits |
|--------|----------------|-----|---------------------|----------------------------------------|
| `passive.security_headers` | Passive+ | CWE-693 / CWE-1021 | A05:2021 / WSTG-CONF-07 | Header absence reduces defense-in-depth; does not prove direct exploitation. Proxies/CDNs may inject headers differently per route. |
| `passive.transport_tls` | Passive+ | CWE-319 / CWE-326 | A02:2021 / WSTG-CRYP-01 | Bounded TLS handshake checks protocol/expiry only; does not perform invasive cipher enumeration. |
| `passive.cookies` | Passive+ | CWE-614 / CWE-1004 | A05:2021 / WSTG-SESS-02 | Non-session analytics cookies may intentionally omit `HttpOnly`; raw cookie values are never recorded. |
| `passive.disclosure` | Passive+ | CWE-200 / CWE-209 / CWE-538 | A05:2021 / WSTG-INFO-02 | Only 4 approved baseline paths checked; custom/non-standard backup names are out of scope. |
| `passive.cors_methods` | Passive+ | CWE-942 / CWE-749 | A05:2021 / WSTG-CLNT-07 | Uses a single synthetic `Origin` check and safe `OPTIONS`; cannot prove sensitive authenticated data exposure without session context. |
| `passive.waf_cdn` & `tech_fingerprint` | Passive+ | CWE-200 | A06:2021 / WSTG-INFO-08 | Banner/asset hints can be spoofed or patched via OS backports; CVE matches are marked low confidence unless verified. |
| `active.sqli` | Safe Active+ | CWE-89 | A03:2021 / WSTG-INPV-05 | Harmless syntax probe + boolean differential with baseline-stability guard; ignores generic 500s. Time-based blind SQLi and second-order SQLi are intentionally excluded for target safety. |
| `active.xss` | Safe Active+ | CWE-79 | A03:2021 / WSTG-INPV-01 | Harmless unique marker (`vdXss79Probe`) classifies output context & encoding. Encoded reflection is marked `informational`. Stored/blind XSS requires explicit lab context; DOM XSS uses static indicators only. |
| `active.csrf` | Safe Active+ | CWE-352 | A01:2021 / WSTG-SESS-05 | Inspects form hidden fields & `SameSite` without submitting state-changing requests; cannot verify custom JS headers or server-side `Origin` checks automatically. |
| `additional.idor` | Safe Active / Auth Lab | CWE-639 | A01:2021 / WSTG-ATHZ-04 | Automated comparison requires 2+ operator-supplied test identities in Authenticated Lab mode; otherwise emits guided manual validation steps. |
| `additional.open_redirect` | Safe Active+ | CWE-601 | A01:2021 / WSTG-CLNT-04 | Tests strictly with controlled same-scope redirect marker; never sends off-scope URLs. |
| `additional.session_auth_api` | Passive+ | CWE-284 / CWE-307 | A07:2021 / API Top 10 | Passive inventory only; never performs credential stuffing or brute force. |
| `additional.ssrf_traversal` | Safe Active+ | CWE-918 / CWE-22 | A10:2021 / A01:2021 | Static parameter indicators + optional local mock callback or benign non-sensitive lab canonicalization marker only. |
