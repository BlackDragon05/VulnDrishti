"""Deterministic severity rubric, validation status guardrails, and priority calculator."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus

_SEVERITY_BASE_POINTS: dict[Severity, float] = {
    Severity.CRITICAL: 50.0,
    Severity.HIGH: 40.0,
    Severity.MEDIUM: 26.0,
    Severity.LOW: 14.0,
    Severity.INFORMATIONAL: 4.0,
}

_CRITICALITY_MULTIPLIER: dict[str, float] = {
    "critical": 1.25,
    "high": 1.15,
    "medium": 1.0,
    "low": 0.85,
}

_SENSITIVITY_BONUS: dict[str, float] = {
    "restricted": 12.0,
    "confidential": 8.0,
    "internal": 4.0,
    "public": 0.0,
}


def enforce_validation_guardrails(
    *,
    category: FindingCategory,
    proposed_status: ValidationStatus,
    evidence: dict[str, object],
) -> ValidationStatus:
    """Enforce non-negotiable rules preventing premature Confirmed status.

    Never mark a finding Confirmed from a banner, version string, missing header,
    or generic HTTP 500 error alone.
    """
    banner_only = bool(evidence.get("banner_only"))
    missing_header_only = bool(evidence.get("missing_header_only"))
    generic_error_only = bool(evidence.get("generic_error_only"))

    if banner_only or missing_header_only or generic_error_only:
        if proposed_status == ValidationStatus.CONFIRMED:
            return (
                ValidationStatus.INFORMATIONAL
                if category in {FindingCategory.TECHNOLOGY, FindingCategory.WAF_CDN}
                else ValidationStatus.POTENTIAL
            )

    if category in {
        FindingCategory.TECHNOLOGY,
        FindingCategory.WAF_CDN,
        FindingCategory.THREAT_INTELLIGENCE,
    }:
        if proposed_status == ValidationStatus.CONFIRMED:
            return ValidationStatus.INFORMATIONAL

    if category == FindingCategory.SECURITY_HEADERS and proposed_status == ValidationStatus.CONFIRMED:
        return ValidationStatus.POTENTIAL

    if category == FindingCategory.CSRF and proposed_status == ValidationStatus.CONFIRMED:
        if not evidence.get("controlled_lab_verified"):
            return ValidationStatus.POTENTIAL

    return proposed_status


def compute_priority_score(
    *,
    severity: Severity,
    confidence: Confidence,
    validation_status: ValidationStatus,
    asset_criticality: str = "medium",
    data_sensitivity: str = "internal",
    externally_exposed: bool = True,
) -> tuple[float, dict[str, object]]:
    """Compute a deterministic remediation priority score (0-100) with transparent factors.

    Kept strictly separate from AI output and from raw vulnerability severity.
    """
    sev_pts = _SEVERITY_BASE_POINTS[severity]
    conf_pts = confidence.score * 22.0
    exposure_pts = 10.0 if externally_exposed else 4.0
    sensitivity_pts = _SENSITIVITY_BONUS.get(data_sensitivity.lower(), 4.0)
    crit_mult = _CRITICALITY_MULTIPLIER.get(asset_criticality.lower(), 1.0)

    status_factor = {
        ValidationStatus.CONFIRMED: 1.0,
        ValidationStatus.POTENTIAL: 0.9,
        ValidationStatus.NEEDS_MANUAL_REVIEW: 0.8,
        ValidationStatus.INFORMATIONAL: 0.5,
        ValidationStatus.NOT_TESTED: 0.4,
    }[validation_status]

    raw_score = (sev_pts + conf_pts + exposure_pts + sensitivity_pts) * crit_mult * status_factor
    bounded = round(min(100.0, max(0.0, raw_score)), 2)

    factors = {
        "severity": severity.value,
        "severity_points": sev_pts,
        "confidence": confidence.value,
        "confidence_points": round(conf_pts, 2),
        "validation_status": validation_status.value,
        "status_factor": status_factor,
        "exposure": "external" if externally_exposed else "local_or_internal",
        "exposure_points": exposure_pts,
        "asset_criticality": asset_criticality.lower(),
        "criticality_multiplier": crit_mult,
        "data_sensitivity": data_sensitivity.lower(),
        "sensitivity_bonus": sensitivity_pts,
        "final_score": bounded,
    }
    return bounded, factors
