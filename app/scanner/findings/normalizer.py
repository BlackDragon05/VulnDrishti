"""Finding normalization, stable SHA-256 fingerprinting, deduplication, and sanitization."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.core.security import sanitize_evidence
from app.scanner.checks.base import RawFinding
from app.scanner.findings.references import get_category_reference
from app.scanner.findings.severity import compute_priority_score, enforce_validation_guardrails

_CONFIDENCE_ORDER = {
    Confidence.CONFIRMED: 4,
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}

_VALIDATION_ORDER = {
    ValidationStatus.CONFIRMED: 5,
    ValidationStatus.POTENTIAL: 4,
    ValidationStatus.NEEDS_MANUAL_REVIEW: 3,
    ValidationStatus.INFORMATIONAL: 2,
    ValidationStatus.NOT_TESTED: 1,
}


@dataclass(frozen=True)
class NormalizedFinding:
    """Canonical finding schema ready for persistence, reporting, and comparison."""

    fingerprint: str
    check_id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    validation_status: ValidationStatus
    priority_score: float
    priority_factors: dict[str, Any]
    endpoint_url: str
    parameter: str
    method: str
    description: str
    impact: str
    remediation: str
    evidence: dict[str, Any]
    cwe_id: str
    cve_ids: tuple[str, ...]
    cvss_vector: str
    cvss_score: float | None
    owasp_category: str
    wstg_id: str
    references: tuple[str, ...]


def compute_fingerprint(
    *,
    check_id: str,
    category: FindingCategory,
    endpoint_url: str,
    parameter: str = "",
    method: str = "GET",
    title: str = "",
) -> str:
    """Generate a stable SHA-256 fingerprint across scans for dedupe and comparison."""
    parsed = urlsplit(endpoint_url)
    normalized_location = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}"
    basis = "|".join(
        [
            check_id.strip().lower(),
            category.value,
            normalized_location,
            parameter.strip().lower(),
            method.strip().upper(),
            title.strip().lower(),
        ]
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


class FindingNormalizer:
    """Normalizes RawFinding instances, enforces guardrails, sanitizes evidence, and deduplicates."""

    def normalize(
        self,
        raw: RawFinding,
        *,
        asset_criticality: str = "medium",
        data_sensitivity: str = "internal",
        externally_exposed: bool = True,
    ) -> NormalizedFinding:
        sanitized_ev = sanitize_evidence(raw.evidence, max_len=400)
        ev_dict = sanitized_ev if isinstance(sanitized_ev, dict) else {"summary": str(sanitized_ev)}

        safe_validation = enforce_validation_guardrails(
            category=raw.category,
            proposed_status=raw.validation_status,
            evidence=ev_dict,
        )

        # Confidence cannot exceed validation certainty when downgraded.
        safe_confidence = raw.confidence
        if (
            safe_validation != ValidationStatus.CONFIRMED
            and safe_confidence == Confidence.CONFIRMED
        ):
            safe_confidence = Confidence.HIGH

        cat_ref = get_category_reference(raw.category)
        priority_score, priority_factors = compute_priority_score(
            severity=raw.severity,
            confidence=safe_confidence,
            validation_status=safe_validation,
            asset_criticality=asset_criticality,
            data_sensitivity=data_sensitivity,
            externally_exposed=externally_exposed,
        )

        fingerprint = compute_fingerprint(
            check_id=raw.check_id,
            category=raw.category,
            endpoint_url=raw.endpoint_url,
            parameter=raw.parameter,
            method=raw.method,
            title=raw.title,
        )

        refs = tuple(dict.fromkeys([*raw.references, *cat_ref.references]))
        return NormalizedFinding(
            fingerprint=fingerprint,
            check_id=raw.check_id,
            title=raw.title,
            category=raw.category,
            severity=raw.severity,
            confidence=safe_confidence,
            validation_status=safe_validation,
            priority_score=priority_score,
            priority_factors=priority_factors,
            endpoint_url=raw.endpoint_url,
            parameter=raw.parameter,
            method=raw.method.upper(),
            description=raw.description,
            impact=raw.impact,
            remediation=raw.remediation,
            evidence=ev_dict,
            cwe_id=raw.cwe_id or cat_ref.cwe_id,
            cve_ids=raw.cve_ids,
            cvss_vector=raw.cvss_vector,
            cvss_score=raw.cvss_score,
            owasp_category=raw.owasp_category or cat_ref.owasp_category,
            wstg_id=raw.wstg_id or cat_ref.wstg_id,
            references=refs,
        )

    def normalize_and_deduplicate(
        self,
        raw_findings: list[RawFinding],
        *,
        asset_criticality: str = "medium",
        data_sensitivity: str = "internal",
        externally_exposed: bool = True,
    ) -> list[NormalizedFinding]:
        """Normalize and merge findings sharing identical fingerprints."""
        by_fp: dict[str, NormalizedFinding] = {}
        for raw in raw_findings:
            norm = self.normalize(
                raw,
                asset_criticality=asset_criticality,
                data_sensitivity=data_sensitivity,
                externally_exposed=externally_exposed,
            )
            existing = by_fp.get(norm.fingerprint)
            if existing is None:
                by_fp[norm.fingerprint] = norm
                continue

            # Keep higher severity, confidence, or validation status on collision.
            if (
                norm.severity.rank,
                _CONFIDENCE_ORDER[norm.confidence],
                _VALIDATION_ORDER[norm.validation_status],
            ) > (
                existing.severity.rank,
                _CONFIDENCE_ORDER[existing.confidence],
                _VALIDATION_ORDER[existing.validation_status],
            ):
                by_fp[norm.fingerprint] = norm

        return sorted(
            by_fp.values(),
            key=lambda item: (item.severity.rank, item.priority_score),
            reverse=True,
        )
