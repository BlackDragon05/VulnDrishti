"""Scan lifecycle service enforcing authorization gates, scope validation, and retention."""

from __future__ import annotations

import logging
import os
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import Flask, current_app

from app.config import RuntimeSettings
from app.core.enums import ScanProfile, ScanStatus, ScopeMode
from app.core.exceptions import AuthorizationError, ScopeViolationError
from app.core.scope import ScopePolicy, normalize_url
from app.core.security import redact_secrets, sanitize_evidence
from app.extensions import db
from app.models.endpoint import Endpoint
from app.models.finding import Finding, ScanEvent
from app.models.scan import Scan
from app.models.target import Target
from app.scanner.jobs import LocalThreadJobRunner
from app.scanner.orchestrator import ScanOrchestrator

logger = logging.getLogger(__name__)

REQUIRED_ACK_KEYS = (
    "ownership_or_permission",
    "acceptable_use",
    "exact_scope_reviewed",
    "profile_impact_reviewed",
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def build_scope_policy_for_target(target: Target, settings: RuntimeSettings) -> ScopePolicy:
    """Construct immutable ScopePolicy for a registered Target."""
    mode = ScopeMode(target.scope_mode)
    if mode == ScopeMode.LOCAL_LAB and not settings.local_lab_mode:
        raise ScopeViolationError(
            "Target requires Local Lab Mode, which is currently disabled in server configuration."
        )
    return ScopePolicy.from_base_url(
        target.base_url,
        scope_mode=mode,
        allow_subdomains=target.allow_subdomains,
        path_allowlist=target.path_allowlist_json or (),
        path_denylist=target.path_denylist_json or (),
        local_lab_allowlist=settings.local_lab_allowlist,
    )


def infer_scope_mode_for_url(base_url: str, settings: RuntimeSettings) -> str:
    """Infer safe ScopeMode from normalized URL host and server allowlist settings."""
    _, host, _, _ = normalize_url(base_url)
    if settings.local_lab_mode and host in settings.local_lab_allowlist:
        return ScopeMode.LOCAL_LAB.value
    return ScopeMode.AUTHORIZED_REMOTE.value


def register_target(
    *,
    name: str,
    base_url: str,
    scope_mode: str = "auto",
    allow_subdomains: bool = False,
    path_allowlist: list[str] | None = None,
    path_denylist: list[str] | None = None,
    asset_criticality: str = "medium",
    data_sensitivity: str = "internal",
    notes: str = "",
    settings: RuntimeSettings,
) -> Target:
    """Validate and register an authorized Target (rejects SSRF/unsafe/malformed URLs)."""
    clean_name = name.strip()
    if len(clean_name) < 2:
        raise ValueError("Target name must be at least 2 characters.")

    norm_url, _, _, _ = normalize_url(base_url)
    resolved_mode = (
        infer_scope_mode_for_url(norm_url, settings)
        if not scope_mode or scope_mode == "auto"
        else scope_mode
    )
    mode = ScopeMode(resolved_mode)

    # Validate against ScopePolicy immediately to block cloud metadata, odd IPs, and
    # unauthorized local/private addresses in Remote mode.
    policy = ScopePolicy.from_base_url(
        norm_url,
        scope_mode=mode,
        allow_subdomains=allow_subdomains,
        path_allowlist=path_allowlist or (),
        path_denylist=path_denylist or (),
        local_lab_allowlist=settings.local_lab_allowlist,
    )
    policy.validate_url(norm_url, resolve_dns=False)

    target = Target(
        name=clean_name,
        base_url=norm_url,
        scope_mode=mode.value,
        allow_subdomains=allow_subdomains,
        path_allowlist_json=path_allowlist or [],
        path_denylist_json=path_denylist or [],
        asset_criticality=asset_criticality,
        data_sensitivity=data_sensitivity,
        notes=notes.strip(),
    )
    db.session.add(target)
    db.session.commit()
    return target


def create_authorized_scan(
    *,
    target: Target,
    profile: str,
    authorized_confirmed: bool,
    acknowledgement_checklist: dict[str, bool],
    authorized_by: str,
    acknowledgement_notes: str = "",
    enabled_checks: list[str] | None = None,
    settings: RuntimeSettings,
) -> Scan:
    """Server-side authorization gate: rejects any scan lacking explicit confirmation."""
    if not authorized_confirmed:
        raise AuthorizationError(
            "Explicit authorization confirmation is required before creating a scan."
        )
    missing = [k for k in REQUIRED_ACK_KEYS if not acknowledgement_checklist.get(k)]
    if missing:
        raise AuthorizationError(
            f"Incomplete authorization checklist; missing confirmations: {', '.join(missing)}."
        )

    scan_profile = ScanProfile(profile)
    scope_policy = build_scope_policy_for_target(target, settings)
    # Validate target URL with DNS check at scan creation time (except unit-test overrides).
    if settings.flask_env != "testing":
        scope_policy.validate_url(target.base_url, resolve_dns=True)
    else:
        scope_policy.validate_url(target.base_url, resolve_dns=False)

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.QUEUED.value,
        profile=scan_profile.value,
        scope_json=scope_policy.to_dict(),
        enabled_checks_json=enabled_checks or [],
        authorized_confirmed=True,
        authorized_by=authorized_by,
        authorized_at=_utcnow(),
        acknowledgement_checklist_json=acknowledgement_checklist,
        acknowledgement_notes=acknowledgement_notes.strip(),
        progress=0,
        scanner_version="0.1.0",
    )
    db.session.add(scan)
    db.session.commit()
    return scan


def execute_scan_sync(
    scan_id: int,
    *,
    settings: RuntimeSettings,
    cancellation_event: threading.Event | None = None,
    transport: Any | None = None,
    threat_intel_service: Any | None = None,
    config_options: dict[str, Any] | None = None,
) -> Scan:
    """Execute a scan synchronously within active Flask app context and persist results."""
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")

    target = scan.target
    scope_policy = build_scope_policy_for_target(target, settings)

    scan.status = ScanStatus.RUNNING.value
    scan.started_at = _utcnow()
    scan.progress = 2
    db.session.commit()

    def _on_progress(prog: Any) -> None:
        s = db.session.get(Scan, scan_id)
        if s is not None:
            s.progress = prog.progress
            s.pages_crawled = prog.pages_crawled
            s.queue_size = prog.queue_size
            s.requests_sent = prog.requests_sent
            db.session.commit()

    try:
        orchestrator = ScanOrchestrator(
            scope_policy=scope_policy,
            profile=ScanProfile(scan.profile),
            enabled_check_ids=scan.enabled_checks_json or (),
            max_pages=settings.scan_default_max_pages,
            max_depth=settings.scan_default_max_depth,
            request_timeout_seconds=settings.scan_request_timeout_seconds,
            max_redirects=settings.scan_max_redirects,
            max_response_bytes=settings.scan_max_response_bytes,
            rate_limit_rps=settings.scan_rate_limit_rps,
            max_concurrency=settings.scan_max_concurrency,
            request_budget=settings.scan_request_budget,
            max_duration_seconds=settings.scan_max_duration_seconds,
            user_agent=settings.scan_user_agent,
            asset_criticality=target.asset_criticality,
            data_sensitivity=target.data_sensitivity,
            cancellation_event=cancellation_event,
            transport=transport,
            config_options=config_options,
        )
        result = orchestrator.run(target.base_url, progress_callback=_on_progress)

        # Persist crawled endpoints.
        for page in result.crawl_result.pages:
            ep = Endpoint(
                scan_id=scan.id,
                url=redact_secrets(page.url)[:1024],
                normalized_url=redact_secrets(page.normalized_url)[:1024],
                method="GET",
                status_code=page.status_code,
                content_type=page.content_type[:128],
                source=page.source,
                depth=page.depth,
                headers_json=sanitize_evidence(page.headers, max_len=250),
                params_json=list(page.query_params.keys()),
                forms_json=[
                    {
                        "action": f.action,
                        "method": f.method,
                        "inputs": [{"name": i.name, "type": i.input_type} for i in f.inputs],
                    }
                    for f in page.forms
                ],
            )
            db.session.add(ep)

        all_findings = list(result.findings)

        # Optional threat-intelligence enrichment (never blocks or fails local scan).
        if threat_intel_service is not None:
            try:
                techs = result.observations.get("technologies", [])
                intel_findings, intel_notes = threat_intel_service.enrich_scan_results(
                    scan_id=scan.id,
                    target_id=target.id,
                    target_url=target.base_url,
                    technologies=techs,
                    asset_criticality=target.asset_criticality,
                    data_sensitivity=target.data_sensitivity,
                    externally_exposed=target.scope_mode == ScopeMode.AUTHORIZED_REMOTE.value,
                )
                all_findings.extend(intel_findings)
                for note in intel_notes:
                    db.session.add(
                        ScanEvent(
                            scan_id=scan.id,
                            level="info",
                            event_type=f"intel_{note['provider']}",
                            message=redact_secrets(note["message"]),
                        )
                    )
            except Exception as exc:
                logger.warning("Threat-intel enrichment skipped cleanly: %s", exc)
                db.session.add(
                    ScanEvent(
                        scan_id=scan.id,
                        level="warning",
                        event_type="intel_degraded",
                        message=f"External enrichment skipped cleanly: {type(exc).__name__}",
                    )
                )

        # Deduplicate across local + enrichment findings and persist.
        seen_fps: set[str] = set()
        now = _utcnow()
        for nf in all_findings:
            if nf.fingerprint in seen_fps:
                continue
            seen_fps.add(nf.fingerprint)
            db.session.add(
                Finding(
                    scan_id=scan.id,
                    target_id=target.id,
                    fingerprint=nf.fingerprint,
                    check_id=nf.check_id,
                    title=nf.title[:256],
                    category=nf.category.value,
                    severity=nf.severity.value,
                    confidence=nf.confidence.value,
                    validation_status=nf.validation_status.value,
                    priority_score=nf.priority_score,
                    priority_factors_json=nf.priority_factors,
                    endpoint_url=nf.endpoint_url[:1024],
                    parameter=nf.parameter[:128],
                    method=nf.method[:16],
                    description=nf.description,
                    impact=nf.impact,
                    remediation=nf.remediation,
                    evidence_json=nf.evidence,
                    cwe_id=nf.cwe_id,
                    cve_ids_json=list(nf.cve_ids),
                    cvss_vector=nf.cvss_vector,
                    cvss_score=nf.cvss_score,
                    owasp_category=nf.owasp_category,
                    wstg_id=nf.wstg_id,
                    references_json=list(nf.references),
                    first_seen=now,
                    last_seen=now,
                )
            )

        for ev in result.events:
            db.session.add(
                ScanEvent(
                    scan_id=scan.id,
                    level=ev.level,
                    event_type=ev.event_type,
                    message=redact_secrets(ev.message),
                    details_json=sanitize_evidence(ev.details),
                )
            )

        # Derive observed asset criticality & data sensitivity after scan when registered via simplified form.
        if target.notes == "auto_classification":
            has_auth_or_forms = any(
                any(inp.input_type == "password" for inp in form.inputs)
                or form.method in {"POST", "PUT", "DELETE"}
                for p in result.crawl_result.pages
                for form in p.forms
            )
            has_api = any("/api/" in p.normalized_url.lower() for p in result.crawl_result.pages)
            has_high_or_crit = any(
                f.severity.value in {"high", "critical"} for f in all_findings
            )
            if any(f.severity.value == "critical" for f in all_findings):
                target.asset_criticality = "critical"
                target.data_sensitivity = "restricted"
            elif has_high_or_crit or (has_auth_or_forms and has_api):
                target.asset_criticality = "high"
                target.data_sensitivity = "confidential"
            elif has_auth_or_forms or has_api or result.crawl_result.pages:
                target.asset_criticality = "medium"
                target.data_sensitivity = "internal"
            else:
                target.asset_criticality = "low"
                target.data_sensitivity = "public"

        scan.pages_crawled = len(result.crawl_result.pages)
        scan.queue_size = 0
        scan.requests_sent = result.requests_sent
        scan.progress = 100
        scan.completed_at = now
        if result.stopped_reason == "cancelled":
            scan.status = ScanStatus.CANCELLED.value
        elif result.stopped_reason == "paused":
            scan.status = ScanStatus.PAUSED.value
        else:
            scan.status = ScanStatus.COMPLETED.value
        db.session.commit()
        return scan
    except Exception as exc:
        logger.exception("Scan %s failed safely", scan_id)
        scan = db.session.get(Scan, scan_id)
        if scan is not None:
            scan.status = ScanStatus.FAILED.value
            scan.error_summary = redact_secrets(f"{type(exc).__name__}: {exc}")[:500]
            scan.completed_at = _utcnow()
            db.session.add(
                ScanEvent(
                    scan_id=scan.id,
                    level="error",
                    event_type="scan_failed",
                    message=scan.error_summary,
                )
            )
            db.session.commit()
        raise


def launch_background_scan(
    app: Flask,
    job_runner: LocalThreadJobRunner,
    scan_id: int,
    threat_intel_service: Any | None = None,
) -> None:
    """Dispatch a scan via background thread locally, or inline on serverless runtimes."""
    settings: RuntimeSettings = app.config["VULNDRISHTI_SETTINGS"]

    if os.getenv("VERCEL", "").strip().lower() in {"1", "true", "yes"}:
        with app.app_context():
            try:
                execute_scan_sync(
                    scan_id,
                    settings=settings,
                    threat_intel_service=threat_intel_service,
                )
            except Exception:
                logger.debug("Serverless scan %s ended after persisting failure state", scan_id)
        return

    def _task(cancel_event: threading.Event) -> None:
        with app.app_context():
            try:
                execute_scan_sync(
                    scan_id,
                    settings=settings,
                    cancellation_event=cancel_event,
                    threat_intel_service=threat_intel_service,
                )
            except Exception:
                logger.debug("Background scan %s ended after persisting failure state", scan_id)

    job_runner.submit(scan_id, _task)


def cancel_scan(scan: Scan) -> bool:
    """Cancel a queued or running scan cooperatively."""
    runner: LocalThreadJobRunner | None = current_app.extensions.get("job_runner")
    signalled = runner.cancel(scan.id) if runner is not None else False
    if scan.status in {
        ScanStatus.PENDING.value,
        ScanStatus.QUEUED.value,
        ScanStatus.RUNNING.value,
    }:
        scan.status = (
            ScanStatus.CANCELLING.value if signalled else ScanStatus.CANCELLED.value
        )
        db.session.add(
            ScanEvent(
                scan_id=scan.id,
                level="warning",
                event_type="cancel_requested",
                message="Operator requested scan cancellation.",
            )
        )
        db.session.commit()
    return True


def enforce_data_retention(retention_days: int) -> int:
    """Purge scan records older than retention_days and return count deleted."""
    cutoff = _utcnow() - timedelta(days=max(1, retention_days))
    old_scans = Scan.query.filter(Scan.created_at < cutoff).all()
    count = len(old_scans)
    for scan in old_scans:
        db.session.delete(scan)
    db.session.commit()
    return count
