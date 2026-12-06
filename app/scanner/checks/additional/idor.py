"""Guided IDOR / Broken Access Control assessment using operator-supplied test identities."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_OBJECT_ID_PATH_RE = re.compile(r"/(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)", re.IGNORECASE)
_OBJECT_ID_PARAM_HINTS = ("id", "user_id", "account_id", "order_id", "doc_id", "record_id", "profile_id", "invoice_id")


class IDORCheck(BaseCheck):
    """Detect object-reference routes and run 2-identity lab comparison when authorized."""

    check_id = "additional.idor"
    name = "IDOR & Broken Access Control Assessment"
    category = FindingCategory.ACCESS_CONTROL
    mode = "additional"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 10

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        candidate_urls: list[tuple[str, str]] = []
        seen_paths: set[str] = set()

        for page in context.pages:
            parsed = urlsplit(page.final_url)
            if parsed.path in seen_paths:
                continue

            if _OBJECT_ID_PATH_RE.search(parsed.path):
                seen_paths.add(parsed.path)
                candidate_urls.append((page.final_url, "path_object_id"))
                continue

            matching_params = [
                p for p in page.query_params if p.lower() in _OBJECT_ID_PARAM_HINTS
            ]
            if matching_params:
                seen_paths.add(parsed.path)
                candidate_urls.append((page.final_url, f"query_param:{matching_params[0]}"))

        # Controlled two-identity comparison (Authenticated Lab mode with 2+ test identities).
        identities = context.auth_identities or []
        if context.profile == ScanProfile.AUTHENTICATED_LAB and len(identities) >= 2:
            id_a = identities[0]
            id_b = identities[1]
            test_records = id_a.get("owned_urls") or []
            for rec_url in test_records[:5]:
                if context.remaining_budget_for_check(2) < 2:
                    break
                try:
                    resp_a = context.http_client.get(
                        rec_url,
                        headers=id_a.get("headers"),
                        cookies=id_a.get("cookies"),
                    )
                    resp_b = context.http_client.get(
                        rec_url,
                        headers=id_b.get("headers"),
                        cookies=id_b.get("cookies"),
                    )
                except (ScopeViolationError, HttpClientSafetyError):
                    continue

                if (
                    resp_a.status_code == 200
                    and resp_b.status_code == 200
                    and abs(len(resp_a.text) - len(resp_b.text)) <= 40
                    and len(resp_b.text.strip()) > 20
                ):
                    findings.append(
                        RawFinding(
                            check_id="additional.idor.cross_identity_access",
                            title="Potential IDOR: secondary test identity accessed primary test record",
                            category=FindingCategory.ACCESS_CONTROL,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=rec_url,
                            description=(
                                "Using two operator-controlled lab identities, Identity B received an HTTP 200 "
                                "response structurally similar to Identity A for Identity A's test record."
                            ),
                            impact="Missing object-level authorization can allow horizontal privilege escalation.",
                            remediation="Enforce server-side ownership/tenant authorization checks on every object lookup.",
                            evidence={
                                "identity_a": id_a.get("name", "identity_a"),
                                "identity_b": id_b.get("name", "identity_b"),
                                "status_a": resp_a.status_code,
                                "status_b": resp_b.status_code,
                                "length_a": len(resp_a.text),
                                "length_b": len(resp_b.text),
                                "guided_manual_steps": [
                                    "Confirm record belongs exclusively to Identity A.",
                                    "Verify response body contains Identity A fields and not public metadata.",
                                ],
                            },
                            cwe_id="CWE-639",
                        )
                    )

        # Guided manual validation workflow for discovered object-ID routes.
        for url, reason in candidate_urls[:10]:
            findings.append(
                RawFinding(
                    check_id="additional.idor.guided_review",
                    title=f"Object identifier route detected ({reason}) — guided authorization review",
                    category=FindingCategory.ACCESS_CONTROL,
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    endpoint_url=url,
                    description=(
                        f"Route exposes an object identifier ({reason}). Safe automated crawling "
                        "never attempts unauthorized access across real user records."
                    ),
                    impact="If object-level authorization is absent, unauthorized users may read or modify records.",
                    remediation="Enforce object-level authorization checks and validate session ownership on the server.",
                    evidence={
                        "detection_signal": reason,
                        "manual_validation_workflow": [
                            "1. Create two operator-owned test accounts (User A and User B).",
                            "2. Capture an object ID belonging solely to User A.",
                            "3. Replay the request authenticated as User B and verify HTTP 403/404 is returned.",
                        ],
                    },
                    cwe_id="CWE-639",
                )
            )

        return findings
