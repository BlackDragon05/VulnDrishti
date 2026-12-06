"""Synthetic local-lab demonstration data seeder (never contains real targets)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.core.enums import (
    Confidence,
    FindingCategory,
    ScanProfile,
    ScanStatus,
    ScopeMode,
    Severity,
    ValidationStatus,
)
from app.extensions import db
from app.models.endpoint import Endpoint
from app.models.finding import Finding, ScanEvent
from app.models.integration import IntelligenceRecord
from app.models.scan import Scan
from app.models.target import Target
from app.scanner.findings.normalizer import compute_fingerprint
from app.scanner.findings.severity import compute_priority_score
from app.services.ai_service import AIService


def seed_synthetic_demo_data() -> Target:
    """Populate synthetic local-lab demo data for academic walkthroughs."""
    existing = Target.query.filter_by(base_url="http://127.0.0.1:5050/").first()
    if existing is not None:
        return existing

    now = datetime.now(UTC)
    target = Target(
        name="Local Lab Demo App (Synthetic)",
        base_url="http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB.value,
        allow_subdomains=False,
        asset_criticality="high",
        data_sensitivity="confidential",
        notes="Synthetic local lab fixture for authorized VulnDrishti demonstrations.",
    )
    db.session.add(target)
    db.session.flush()

    scope_snapshot = {
        "scope_mode": ScopeMode.LOCAL_LAB.value,
        "allowed_hosts": ["127.0.0.1"],
        "allowed_ports": [80, 443, 5050],
        "allow_subdomains": False,
        "path_allowlist": [],
        "path_denylist": ["/logout", "/delete"],
    }
    checklist = {
        "ownership_or_permission": True,
        "acceptable_use": True,
        "exact_scope_reviewed": True,
        "profile_impact_reviewed": True,
    }

    # Scan 1 (Baseline)
    scan1 = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED.value,
        profile=ScanProfile.SAFE_ACTIVE.value,
        scope_json=scope_snapshot,
        authorized_confirmed=True,
        authorized_by="admin",
        authorized_at=now - timedelta(days=2),
        acknowledgement_checklist_json=checklist,
        acknowledgement_notes="Local academic lab run #1",
        progress=100,
        pages_crawled=5,
        requests_sent=28,
        started_at=now - timedelta(days=2),
        completed_at=now - timedelta(days=2) + timedelta(seconds=12),
        created_at=now - timedelta(days=2),
    )
    db.session.add(scan1)
    db.session.flush()

    # Scan 2 (Follow-up after fixing reflected XSS, with one new observation)
    scan2 = Scan(
        target_id=target.id,
        status=ScanStatus.COMPLETED.value,
        profile=ScanProfile.SAFE_ACTIVE.value,
        scope_json=scope_snapshot,
        authorized_confirmed=True,
        authorized_by="admin",
        authorized_at=now - timedelta(hours=3),
        acknowledgement_checklist_json=checklist,
        acknowledgement_notes="Local academic lab run #2 after partial remediation",
        progress=100,
        pages_crawled=6,
        requests_sent=31,
        started_at=now - timedelta(hours=3),
        completed_at=now - timedelta(hours=3) + timedelta(seconds=14),
        created_at=now - timedelta(hours=3),
    )
    db.session.add(scan2)
    db.session.flush()

    for sc in (scan1, scan2):
        db.session.add(
            Endpoint(
                scan_id=sc.id,
                url="http://127.0.0.1:5050/",
                normalized_url="http://127.0.0.1:5050/",
                method="GET",
                status_code=200,
                content_type="text/html",
                source="seed",
                depth=0,
            )
        )
        db.session.add(
            Endpoint(
                scan_id=sc.id,
                url="http://127.0.0.1:5050/search?q=test",
                normalized_url="http://127.0.0.1:5050/search?q=test",
                method="GET",
                status_code=200,
                content_type="text/html",
                source="link",
                depth=1,
                params_json=["q"],
            )
        )
        db.session.add(
            ScanEvent(
                scan_id=sc.id,
                level="info",
                event_type="scan_completed",
                message="Synthetic local lab scan finished cleanly.",
            )
        )

    def _make_finding(
        scan_obj: Scan,
        *,
        check_id: str,
        title: str,
        category: FindingCategory,
        severity: Severity,
        confidence: Confidence,
        validation_status: ValidationStatus,
        endpoint_url: str,
        parameter: str,
        cwe_id: str,
        evidence: dict,
        impact: str,
        remediation: str,
    ) -> Finding:
        fp = compute_fingerprint(
            check_id=check_id,
            category=category,
            endpoint_url=endpoint_url,
            parameter=parameter,
            method="GET",
            title=title,
        )
        prio, factors = compute_priority_score(
            severity=severity,
            confidence=confidence,
            validation_status=validation_status,
            asset_criticality="high",
            data_sensitivity="confidential",
            externally_exposed=False,
        )
        return Finding(
            scan_id=scan_obj.id,
            target_id=target.id,
            fingerprint=fp,
            check_id=check_id,
            title=title,
            category=category.value,
            severity=severity.value,
            confidence=confidence.value,
            validation_status=validation_status.value,
            priority_score=prio,
            priority_factors_json=factors,
            endpoint_url=endpoint_url,
            parameter=parameter,
            method="GET",
            description=title,
            impact=impact,
            remediation=remediation,
            evidence_json=evidence,
            cwe_id=cwe_id,
            owasp_category="OWASP Top 10:2021",
            wstg_id="WSTG-INPV-01",
            first_seen=scan_obj.created_at,
            last_seen=scan_obj.created_at,
        )

    # Recurring finding across both scans: Missing CSP
    for sc in (scan1, scan2):
        db.session.add(
            _make_finding(
                sc,
                check_id="passive.security_headers.missing_csp",
                title="Missing Content-Security-Policy (CSP) header",
                category=FindingCategory.SECURITY_HEADERS,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                validation_status=ValidationStatus.POTENTIAL,
                endpoint_url="http://127.0.0.1:5050/",
                parameter="",
                cwe_id="CWE-693",
                evidence={"header": "content-security-policy", "observed": "absent", "missing_header_only": True},
                impact="Reduces defense-in-depth against client-side script injection.",
                remediation="Configure Content-Security-Policy: default-src 'self'.",
            )
        )

    # Resolved finding (present in scan1 only)
    db.session.add(
        _make_finding(
            scan1,
            check_id="active.xss.reflected_unencoded",
            title="Unencoded reflection in html_body via 'q'",
            category=FindingCategory.XSS,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            validation_status=ValidationStatus.POTENTIAL,
            endpoint_url="http://127.0.0.1:5050/search?q=test",
            parameter="q",
            cwe_id="CWE-79",
            evidence={"parameter": "q", "context": "html_body", "potentially_executable": True},
            impact="Unencoded reflection allows arbitrary JavaScript execution.",
            remediation="HTML-encode query reflection in template rendering.",
        )
    )

    # New finding in scan2: SQL error signature
    sqli_finding = _make_finding(
        scan2,
        check_id="active.sqli.error_signature",
        title="SQL error signature triggered via 'id' (SQLite)",
        category=FindingCategory.SQL_INJECTION,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.POTENTIAL,
        endpoint_url="http://127.0.0.1:5050/item?id=1",
        parameter="id",
        cwe_id="CWE-89",
        evidence={"parameter": "id", "db_family": "SQLite", "safe_error_signature": "sqlite3.OperationalError"},
        impact="Untrusted input appears to alter SQL query syntax.",
        remediation="Use parameterized SQL queries.",
    )
    db.session.add(sqli_finding)
    db.session.add(
        IntelligenceRecord(
            provider="nvd",
            indicator_type="technology_version",
            indicator_value="Werkzeug 3.1.3",
            target_id=target.id,
            scan_id=scan2.id,
            match_confidence="low",
            result_json={"note": "Synthetic sample NVD provenance record"},
            source_url="https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Werkzeug",
            retrieved_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    db.session.commit()

    ai_service = AIService(gemini_enabled=False)
    ai_service.generate_finding_analysis(sqli_finding, persist=True)
    ai_service.generate_scan_summary(scan2, persist=True)
    return target
