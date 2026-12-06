"""Passive transport, mixed-content, insecure form, and bounded TLS inspection."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding


class TransportAndTLSCheck(BaseCheck):
    """Check HTTPS usage, HTTP->HTTPS redirect, mixed content, insecure forms, and TLS certs."""

    check_id = "passive.transport_tls"
    name = "Transport Security & Bounded TLS Inspection"
    category = FindingCategory.TRANSPORT_TLS
    mode = "passive"
    request_budget = 2

    def run(self, context: CheckContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not context.pages:
            return findings

        primary = context.pages[0]
        parsed_target = urlsplit(primary.final_url)

        if parsed_target.scheme == "http":
            findings.append(
                RawFinding(
                    check_id="passive.transport_tls.cleartext_http",
                    title="Application served over unencrypted HTTP",
                    category=FindingCategory.TRANSPORT_TLS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=primary.final_url,
                    description="The target responds over cleartext HTTP without forcing HTTPS.",
                    impact="Traffic, credentials, and session cookies can be intercepted in transit.",
                    remediation="Serve all endpoints over HTTPS and redirect HTTP traffic to HTTPS.",
                    evidence={"scheme": "http", "final_url": primary.final_url},
                    cwe_id="CWE-319",
                )
            )
        elif parsed_target.scheme == "https":
            # Safe check: test if plain HTTP on port 80 redirects to HTTPS (only if allowed).
            http_url = urlunsplit(("http", parsed_target.hostname or "", parsed_target.path or "/", "", ""))
            if (
                context.remaining_budget_for_check(1) >= 1
                and context.http_client.scope_policy.is_url_in_scope(http_url, resolve_dns=False)
            ):
                try:
                    resp = context.http_client.get(http_url)
                    if not resp.final_url.startswith("https://"):
                        findings.append(
                            RawFinding(
                                check_id="passive.transport_tls.no_http_to_https_redirect",
                                title="Plain HTTP endpoint does not redirect to HTTPS",
                                category=FindingCategory.TRANSPORT_TLS,
                                severity=Severity.LOW,
                                confidence=Confidence.MEDIUM,
                                validation_status=ValidationStatus.POTENTIAL,
                                endpoint_url=http_url,
                                description="Requesting the HTTP origin did not redirect to HTTPS.",
                                impact="First-visit users typing the bare hostname remain on HTTP.",
                                remediation="Configure a permanent 301/308 redirect from HTTP to HTTPS.",
                                evidence={"http_url": http_url, "final_url": resp.final_url},
                                cwe_id="CWE-319",
                            )
                        )
                except (ScopeViolationError, HttpClientSafetyError):
                    pass

            # Bounded TLS protocol/certificate observation (no brute force/scanning).
            if not context.config_options.get("skip_tls_socket_check", False):
                findings.extend(self._inspect_tls(parsed_target.hostname or "", parsed_target.port or 443, primary.final_url, context))

        # Check mixed-content assets & insecure form submissions across all crawled pages.
        for page in context.pages:
            page_is_https = page.final_url.startswith("https://")
            if page_is_https:
                mixed_assets = [a for a in page.asset_urls if a.startswith("http://")]
                if mixed_assets:
                    findings.append(
                        RawFinding(
                            check_id="passive.transport_tls.mixed_content",
                            title="Mixed-content cleartext asset references on HTTPS page",
                            category=FindingCategory.TRANSPORT_TLS,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            description="An HTTPS page references subresources over unencrypted http://.",
                            impact="Active mixed scripts/styles allow network attackers to alter page behavior.",
                            remediation="Load all scripts, stylesheets, and images over HTTPS.",
                            evidence={"mixed_assets_sample": mixed_assets[:5]},
                            cwe_id="CWE-319",
                        )
                    )

            for form in page.forms:
                has_password = any(inp.input_type == "password" for inp in form.inputs)
                action_is_http = form.action.startswith("http://")
                if action_is_http and (page_is_https or has_password):
                    findings.append(
                        RawFinding(
                            check_id="passive.transport_tls.insecure_form_transport",
                            title="Form submits data over unencrypted HTTP",
                            category=FindingCategory.TRANSPORT_TLS,
                            severity=Severity.HIGH if has_password else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            method=form.method,
                            description="HTML form action targets a plain http:// endpoint.",
                            impact="Submitted form fields (including credentials) may be exposed in transit.",
                            remediation="Update the form action and host endpoint to use HTTPS exclusively.",
                            evidence={
                                "form_action": form.action,
                                "form_method": form.method,
                                "contains_password_field": has_password,
                            },
                            cwe_id="CWE-319",
                        )
                    )

        return findings

    def _inspect_tls(
        self,
        hostname: str,
        port: int,
        endpoint_url: str,
        context: CheckContext,
    ) -> list[RawFinding]:
        results: list[RawFinding] = []
        if not hostname:
            return results

        try:
            validated = context.http_client.scope_policy.validate_url(endpoint_url, resolve_dns=True)
            connect_host = validated.resolved_ips[0] if validated.resolved_ips else hostname
            ctx = ssl.create_default_context()
            with socket.create_connection((connect_host, port), timeout=3.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    protocol = tls_sock.version() or "unknown"
                    cert = tls_sock.getpeercert()
        except Exception:
            # Skip gracefully when running against mock transports or local non-TLS test servers.
            return results

        if protocol in {"TLSv1", "TLSv1.1", "SSLv3"}:
            results.append(
                RawFinding(
                    check_id="passive.transport_tls.deprecated_protocol",
                    title=f"Deprecated TLS protocol negotiated ({protocol})",
                    category=FindingCategory.TRANSPORT_TLS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=endpoint_url,
                    description=f"Server negotiated deprecated protocol {protocol}.",
                    impact="Older TLS protocols have known cryptographic weaknesses.",
                    remediation="Disable TLS 1.0/1.1 and enable TLS 1.2 and TLS 1.3 only.",
                    evidence={"negotiated_protocol": protocol},
                    cwe_id="CWE-326",
                )
            )

        if cert and "notAfter" in cert:
            try:
                expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=UTC
                )
                days_left = (expiry - datetime.now(UTC)).days
                if days_left < 0:
                    results.append(
                        RawFinding(
                            check_id="passive.transport_tls.expired_certificate",
                            title="TLS certificate is expired",
                            category=FindingCategory.TRANSPORT_TLS,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=endpoint_url,
                            description="The presented X.509 certificate has passed its validity date.",
                            impact="Clients receive security warnings and trust cannot be established.",
                            remediation="Renew and deploy a valid TLS certificate.",
                            evidence={"not_after": cert["notAfter"], "days_remaining": days_left},
                            cwe_id="CWE-298",
                        )
                    )
                elif days_left <= 14:
                    results.append(
                        RawFinding(
                            check_id="passive.transport_tls.expiring_certificate",
                            title="TLS certificate expiring soon",
                            category=FindingCategory.TRANSPORT_TLS,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.INFORMATIONAL,
                            endpoint_url=endpoint_url,
                            description=f"Certificate expires in {days_left} day(s).",
                            impact="Imminent expiration may cause service outage or trust errors.",
                            remediation="Configure automated certificate renewal (e.g., ACME).",
                            evidence={"not_after": cert["notAfter"], "days_remaining": days_left},
                            cwe_id="CWE-298",
                        )
                    )
            except ValueError as exc:
                results.append(
                    RawFinding(
                        check_id="passive.transport_tls.cert_parse_note",
                        title="TLS certificate validity date could not be parsed",
                        category=FindingCategory.TRANSPORT_TLS,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.LOW,
                        validation_status=ValidationStatus.INFORMATIONAL,
                        endpoint_url=endpoint_url,
                        description=f"Non-standard certificate timestamp format: {exc}",
                        impact="Informational parsing note only.",
                        remediation="Inspect certificate validity manually if needed.",
                        evidence={"raw_not_after": str(cert.get("notAfter", ""))},
                    )
                )
        return results
