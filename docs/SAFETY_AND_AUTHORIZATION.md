# Safety, Scope Enforcement & Authorization Controls

## 1. Server-Side Authorization Gate

Every scan requires:
1. A registered `Target` whose base URL passes `ScopePolicy` normalization and IP/SSRF validation.
2. Explicit operator confirmation (`authorized_confirmed=True`) and completion of the 4-part acknowledgement checklist:
   - `ownership_or_permission`
   - `acceptable_use`
   - `exact_scope_reviewed`
   - `profile_impact_reviewed`
3. Both the Flask API/UI layer and the SQLite `CHECK (authorized_confirmed = 1)` database constraint reject unconfirmed scans.

## 2. ScopePolicy & Anti-SSRF Guarantees

- **Strict URL Normalization:** Only `http` and `https` schemes allowed. Rejects embedded credentials (`user@host`), backslashes, control characters, and malformed hosts.
- **Odd / Obfuscated IP Rejection:** Blocks octal (`0177.0.0.1`), hex (`0x7f000001`), decimal integer (`2130706433`), and shorthand IPv4 forms.
- **Cloud Metadata & Internal Range Blocking:** Unconditionally blocks cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) and hostnames (`metadata.google.internal`, `metadata`). In `authorized_remote` mode, blocks loopback, RFC1918 private, link-local, CGNAT (`100.64.0.0/10`), multicast, reserved, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) addresses.
- **Anti-DNS-Rebinding:** Resolves DNS on every request and every redirect hop, validating all returned IP addresses.
- **Local Lab Mode:** Non-public addresses are only allowed when `LOCAL_LAB_MODE=true` AND the host/IP is explicitly present in `LOCAL_LAB_ALLOWLIST` AND matches the registered Target host.
- **Default Excluded Paths:** `/logout`, `/signout`, `/delete`, `/remove`, `/destroy`, `/purchase`, `/checkout`, `/payment`, `/pay`, `/upload`, `/email-send`, `/send-email`, `/mailer`.
- **Immutable Policy:** Crawled pages, JavaScript, AI output, and `crt.sh` results can **never** expand a running scan's scope.

## 3. External API Key & Data Hygiene

- API keys (`NVD_API_KEY`, `VIRUSTOTAL_API_KEY`, `GEMINI_API_KEY`) live strictly in backend `.env` variables, never in database tables, frontend code, logs, or reports.
- **crt.sh:** Operates keylessly (`auth_mode = "none"`); no API key is configured or requested.
- **VirusTotal:** Rejects local/private/internal indicators before any network call and enforces public non-commercial terms notices.
- **Secret Redaction:** `SecretRedactionFilter` and `sanitize_evidence` strip cookies, `Authorization` headers, API keys, and truncate response snippets.
