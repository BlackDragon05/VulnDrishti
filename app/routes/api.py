"""Versioned JSON API routes (/api/v1/*) protected by authentication, CSRF, and safe paths."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request, send_file

from app.core.enums import UserRole, ValidationStatus
from app.core.exceptions import (
    AuthorizationError,
    PathSecurityError,
    ScopeViolationError,
)
from app.core.security import safe_join_path
from app.extensions import db
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.target import Target
from app.routes.auth import get_current_user, login_required, role_required
from app.services.report_service import (
    build_scan_export_dict,
    compare_scans,
    render_html_report,
    render_pdf_report,
    save_report_file,
)
from app.services.scan_service import (
    cancel_scan,
    create_authorized_scan,
    enforce_data_retention,
    launch_background_scan,
    register_target,
)

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


def _api_error(code: str, message: str, status: int) -> tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message, "status": status}}), status


@api_bp.get("/health")
def health() -> Any:
    """Unauthenticated liveness probe exposing zero sensitive info."""
    return jsonify({"status": "ok", "service": "vulndrishti", "version": "0.1.0"})


@api_bp.get("/targets")
@login_required
def list_targets() -> Any:
    targets = Target.query.order_by(Target.created_at.desc()).all()
    return jsonify(
        {
            "targets": [
                {
                    "id": t.id,
                    "name": t.name,
                    "base_url": t.base_url,
                    "scope_mode": t.scope_mode,
                    "allow_subdomains": t.allow_subdomains,
                    "asset_criticality": t.asset_criticality,
                    "data_sensitivity": t.data_sensitivity,
                    "created_at": t.created_at.isoformat() if t.created_at else None,
                }
                for t in targets
            ]
        }
    )


@api_bp.post("/targets")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def create_target() -> Any:
    data = request.get_json(silent=True) or {}
    settings = current_app.config["VULNDRISHTI_SETTINGS"]
    try:
        target = register_target(
            name=str(data.get("name") or ""),
            base_url=str(data.get("base_url") or ""),
            scope_mode=str(data.get("scope_mode") or "auto"),
            allow_subdomains=bool(data.get("allow_subdomains", False)),
            path_allowlist=list(data.get("path_allowlist") or []),
            path_denylist=list(data.get("path_denylist") or []),
            asset_criticality=str(data.get("asset_criticality") or "medium"),
            data_sensitivity=str(data.get("data_sensitivity") or "internal"),
            notes=str(data.get("notes") or ""),
            settings=settings,
        )
    except (ValueError, ScopeViolationError) as exc:
        return _api_error("validation_error", str(exc), 400)

    return (
        jsonify(
            {
                "id": target.id,
                "name": target.name,
                "base_url": target.base_url,
                "scope_mode": target.scope_mode,
            }
        ),
        201,
    )


@api_bp.delete("/targets/<int:target_id>")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def delete_target_api(target_id: int) -> Any:
    target = db.session.get(Target, target_id)
    if target is None:
        return _api_error("not_found", "Target not found.", 404)
    for sc in list(target.scans):
        cancel_scan(sc)
    db.session.delete(target)
    db.session.commit()
    return jsonify({"deleted": True, "id": target_id})


@api_bp.get("/scans")
@login_required
def list_scans() -> Any:
    scans = Scan.query.order_by(Scan.created_at.desc()).limit(100).all()
    return jsonify(
        {
            "scans": [
                {
                    "id": s.id,
                    "target_id": s.target_id,
                    "target_name": s.target.name if s.target else "",
                    "status": s.status,
                    "profile": s.profile,
                    "progress": s.progress,
                    "pages_crawled": s.pages_crawled,
                    "requests_sent": s.requests_sent,
                    "created_at": s.created_at.isoformat() if s.created_at else None,
                }
                for s in scans
            ]
        }
    )


@api_bp.post("/scans")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def create_scan() -> Any:
    data = request.get_json(silent=True) or {}
    target_id = data.get("target_id")
    target = db.session.get(Target, target_id) if target_id else None
    if target is None:
        return _api_error("not_found", "Target not found.", 404)

    settings = current_app.config["VULNDRISHTI_SETTINGS"]
    user = get_current_user()
    checklist = data.get("acknowledgement_checklist") or {}
    if not isinstance(checklist, dict):
        checklist = {}

    try:
        scan = create_authorized_scan(
            target=target,
            profile=str(data.get("profile") or "passive"),
            authorized_confirmed=bool(data.get("authorized_confirmed", False)),
            acknowledgement_checklist={str(k): bool(v) for k, v in checklist.items()},
            authorized_by=user.username if user else "admin",
            acknowledgement_notes=str(data.get("acknowledgement_notes") or ""),
            enabled_checks=list(data.get("enabled_checks") or []),
            settings=settings,
        )
    except AuthorizationError as exc:
        return _api_error("authorization_required", str(exc), 403)
    except (ValueError, ScopeViolationError) as exc:
        return _api_error("validation_error", str(exc), 400)

    if data.get("start_async", True):
        runner = current_app.extensions["job_runner"]
        ti_service = current_app.extensions.get("threat_intel_service")
        launch_background_scan(current_app._get_current_object(), runner, scan.id, ti_service)

    return jsonify({"id": scan.id, "status": scan.status, "profile": scan.profile}), 201


@api_bp.get("/scans/<int:scan_id>")
@login_required
def get_scan(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    return jsonify(
        {
            "id": scan.id,
            "target_id": scan.target_id,
            "status": scan.status,
            "profile": scan.profile,
            "progress": scan.progress,
            "pages_crawled": scan.pages_crawled,
            "queue_size": scan.queue_size,
            "requests_sent": scan.requests_sent,
            "findings_count": len(scan.findings),
            "error_summary": scan.error_summary,
        }
    )


@api_bp.post("/scans/<int:scan_id>/cancel")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def cancel_scan_api(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    cancel_scan(scan)
    return jsonify({"id": scan.id, "status": scan.status})


@api_bp.delete("/scans/<int:scan_id>")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def delete_scan_api(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    cancel_scan(scan)
    db.session.delete(scan)
    db.session.commit()
    return jsonify({"deleted": True, "id": scan_id})


@api_bp.delete("/scans")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def clear_scans_api() -> Any:
    all_scans = Scan.query.all()
    count = len(all_scans)
    for sc in all_scans:
        cancel_scan(sc)
        db.session.delete(sc)
    db.session.commit()
    return jsonify({"cleared": True, "deleted_count": count})


@api_bp.get("/scans/<int:scan_id>/export.json")
@login_required
def export_scan_json(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    return jsonify(build_scan_export_dict(scan))


@api_bp.get("/scans/<int:scan_id>/export.html")
@login_required
def export_scan_html(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    html_body = render_html_report(scan)
    report_dir = Path(current_app.config["REPORT_OUTPUT_DIR"])
    filename = f"vulndrishti_scan_{scan.id}.html"
    save_report_file(report_dir, filename, html_body.encode("utf-8"))
    return Response(
        html_body,
        mimetype="text/html",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@api_bp.get("/scans/<int:scan_id>/export.pdf")
@login_required
def export_scan_pdf(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return _api_error("not_found", "Scan not found.", 404)
    pdf_bytes = render_pdf_report(scan)
    report_dir = Path(current_app.config["REPORT_OUTPUT_DIR"])
    filename = f"vulndrishti_scan_{scan.id}.pdf"
    saved_path = save_report_file(report_dir, filename, pdf_bytes)
    return send_file(saved_path, mimetype="application/pdf", as_attachment=True, download_name=filename)


@api_bp.get("/reports/download/<path:filename>")
@login_required
def download_saved_report(filename: str) -> Any:
    """Path-traversal-safe download route for generated report files."""
    report_dir = Path(current_app.config["REPORT_OUTPUT_DIR"])
    try:
        resolved = safe_join_path(report_dir, filename)
    except PathSecurityError as exc:
        return _api_error("invalid_path", str(exc), 400)
    if not resolved.exists() or not resolved.is_file():
        return _api_error("not_found", "Report file not found.", 404)
    return send_file(resolved, as_attachment=True, download_name=resolved.name)


@api_bp.get("/scans/compare")
@login_required
def compare_scans_api() -> Any:
    baseline_id = request.args.get("baseline", type=int)
    current_id = request.args.get("current", type=int)
    if not baseline_id or not current_id:
        return _api_error("validation_error", "Both baseline and current scan IDs are required.", 400)
    base = db.session.get(Scan, baseline_id)
    curr = db.session.get(Scan, current_id)
    if base is None or curr is None:
        return _api_error("not_found", "One or both scans were not found.", 404)
    comp = compare_scans(base, curr)
    return jsonify(
        {
            "baseline_scan_id": comp["baseline_scan_id"],
            "current_scan_id": comp["current_scan_id"],
            "counts": comp["counts"],
            "new": [{"id": f.id, "title": f.title, "severity": f.severity, "fingerprint": f.fingerprint} for f in comp["new"]],
            "resolved": [{"id": f.id, "title": f.title, "severity": f.severity, "fingerprint": f.fingerprint} for f in comp["resolved"]],
            "recurring": [{"id": f.id, "title": f.title, "severity": f.severity, "fingerprint": f.fingerprint} for f in comp["recurring"]],
        }
    )


@api_bp.post("/findings/<int:finding_id>/analysis")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def analyze_finding_api(finding_id: int) -> Any:
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return _api_error("not_found", "Finding not found.", 404)
    ai_service = current_app.extensions["ai_service"]
    record = ai_service.generate_finding_analysis(finding, persist=True)
    return jsonify(
        {
            "analysis_id": record.id,
            "finding_id": finding.id,
            "label": "AI-generated" if record.provider != "offline_fallback" else "Rule-based Assistant",
            "provider": record.provider,
            "model": record.model,
            "output": record.structured_output_json,
            "validation_status_unchanged": finding.validation_status,
        }
    )


@api_bp.post("/findings/<int:finding_id>/review")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def review_finding_api(finding_id: int) -> Any:
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return _api_error("not_found", "Finding not found.", 404)
    data = request.get_json(silent=True) or {}
    new_status = data.get("validation_status")
    if new_status:
        try:
            finding.validation_status = ValidationStatus(str(new_status)).value
        except ValueError:
            return _api_error("validation_error", "Invalid validation_status value.", 400)
    if "is_false_positive" in data:
        finding.is_false_positive = bool(data["is_false_positive"])
    if "manual_review_notes" in data:
        finding.manual_review_notes = str(data["manual_review_notes"])[:2000]
    db.session.commit()
    return jsonify(
        {
            "id": finding.id,
            "validation_status": finding.validation_status,
            "is_false_positive": finding.is_false_positive,
        }
    )


@api_bp.post("/integrations/<provider_name>/test")
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def test_integration_api(provider_name: str) -> Any:
    ti_service = current_app.extensions["threat_intel_service"]
    ai_service = current_app.extensions["ai_service"]
    ok, message = ti_service.test_provider_connection(provider_name, ai_service=ai_service)
    return jsonify({"provider": provider_name, "ok": ok, "message": message})


@api_bp.post("/maintenance/retention")
@role_required(UserRole.ADMINISTRATOR)
def run_retention_cleanup_api() -> Any:
    settings = current_app.config["VULNDRISHTI_SETTINGS"]
    deleted = enforce_data_retention(settings.data_retention_days)
    return jsonify({"deleted_scans": deleted, "retention_days": settings.data_retention_days})
