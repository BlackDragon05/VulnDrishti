"""Server-rendered Jinja2 dashboard routes."""

from __future__ import annotations

from typing import Any

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from app.core.enums import ScanProfile, Severity, UserRole, ValidationStatus
from app.core.exceptions import AuthorizationError, ScopeViolationError
from app.extensions import db
from app.models.ai_analysis import AIAnalysis
from app.models.endpoint import Endpoint
from app.models.finding import Finding, ScanEvent
from app.models.integration import IntegrationConfig, IntelligenceRecord
from app.models.scan import Scan
from app.models.target import Target
from app.routes.auth import get_current_user, login_required, role_required
from app.services.demo_service import seed_synthetic_demo_data
from app.services.report_service import compare_scans
from app.services.scan_service import (
    cancel_scan,
    create_authorized_scan,
    enforce_data_retention,
    launch_background_scan,
    register_target,
)

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def overview() -> Any:
    total_targets = Target.query.count()
    total_scans = Scan.query.count()
    total_findings = Finding.query.filter_by(is_false_positive=False).count()

    sev_counts = {s.value: 0 for s in Severity}
    for f in Finding.query.filter_by(is_false_positive=False).all():
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    recent_scans = Scan.query.order_by(Scan.created_at.desc()).limit(8).all()
    trend_points = []
    for s in reversed(recent_scans):
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for f in s.findings:
            if not f.is_false_positive:
                counts[f.severity] = counts.get(f.severity, 0) + 1
        trend_points.append(
            {
                "scan_id": s.id,
                "label": f"Scan #{s.id}",
                "target": s.target.name if s.target else "",
                "total": sum(counts.values()),
                "actionable": counts["critical"] + counts["high"] + counts["medium"],
                "counts": counts,
            }
        )

    return render_template(
        "dashboard/overview.html",
        total_targets=total_targets,
        total_scans=total_scans,
        total_findings=total_findings,
        sev_counts=sev_counts,
        recent_scans=recent_scans,
        trend_points=trend_points,
    )


@dashboard_bp.route("/demo/seed", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR)
def seed_demo() -> Any:
    seed_synthetic_demo_data()
    flash("Synthetic local-lab demonstration data seeded.", "success")
    return redirect(url_for("dashboard.overview"))


@dashboard_bp.route("/targets", methods=["GET", "POST"])
@login_required
def targets() -> Any:
    settings = current_app.config["VULNDRISHTI_SETTINGS"]
    if request.method == "POST":
        user = get_current_user()
        if user is None or not user.has_role(UserRole.ADMINISTRATOR, UserRole.ANALYST):
            flash("Insufficient role permissions for modifying targets or starting scans.", "error")
            return redirect(url_for("dashboard.targets")), 403
        action = request.form.get("action") or "create_target"
        if action == "create_target":
            allow_paths = [
                p.strip()
                for p in (request.form.get("path_allowlist") or "").split(",")
                if p.strip()
            ]
            deny_paths = [
                p.strip()
                for p in (request.form.get("path_denylist") or "").split(",")
                if p.strip()
            ]
            try:
                register_target(
                    name=request.form.get("name") or "",
                    base_url=request.form.get("base_url") or "",
                    scope_mode=request.form.get("scope_mode") or "authorized_remote",
                    allow_subdomains=bool(request.form.get("allow_subdomains")),
                    path_allowlist=allow_paths,
                    path_denylist=deny_paths,
                    asset_criticality=request.form.get("asset_criticality") or "medium",
                    data_sensitivity=request.form.get("data_sensitivity") or "internal",
                    notes=request.form.get("notes") or "",
                    settings=settings,
                )
                flash("Authorized target registered.", "success")
            except (ValueError, ScopeViolationError) as exc:
                flash(str(exc), "error")
            return redirect(url_for("dashboard.targets"))

        if action == "start_scan":
            target_id = request.form.get("target_id", type=int)
            target = db.session.get(Target, target_id) if target_id else None
            if target is None:
                flash("Selected target was not found.", "error")
                return redirect(url_for("dashboard.targets"))

            checklist = {
                "ownership_or_permission": bool(request.form.get("ack_ownership")),
                "acceptable_use": bool(request.form.get("ack_acceptable_use")),
                "exact_scope_reviewed": bool(request.form.get("ack_scope")),
                "profile_impact_reviewed": bool(request.form.get("ack_profile")),
            }
            user = get_current_user()
            try:
                scan = create_authorized_scan(
                    target=target,
                    profile=request.form.get("profile") or ScanProfile.PASSIVE.value,
                    authorized_confirmed=bool(request.form.get("authorized_confirmed")),
                    acknowledgement_checklist=checklist,
                    authorized_by=user.username if user else "admin",
                    acknowledgement_notes=request.form.get("acknowledgement_notes") or "",
                    settings=settings,
                )
                runner = current_app.extensions["job_runner"]
                ti_service = current_app.extensions.get("threat_intel_service")
                launch_background_scan(
                    current_app._get_current_object(), runner, scan.id, ti_service
                )
                flash(f"Authorized scan #{scan.id} started.", "success")
                return redirect(url_for("dashboard.scan_detail", scan_id=scan.id))
            except (AuthorizationError, ScopeViolationError, ValueError) as exc:
                flash(str(exc), "error")
                return redirect(url_for("dashboard.targets"))

    all_targets = Target.query.order_by(Target.created_at.desc()).all()
    return render_template(
        "dashboard/targets.html",
        targets=all_targets,
        local_lab_mode=settings.local_lab_mode,
        local_lab_allowlist=settings.local_lab_allowlist,
    )


@dashboard_bp.route("/scans")
@login_required
def scans() -> Any:
    status_filter = (request.args.get("status") or "").strip()
    profile_filter = (request.args.get("profile") or "").strip()
    target_filter = request.args.get("target_id", type=int)
    q = (request.args.get("q") or "").strip()

    query = Scan.query.join(Target)
    if status_filter:
        query = query.filter(Scan.status == status_filter)
    if profile_filter:
        query = query.filter(Scan.profile == profile_filter)
    if target_filter:
        query = query.filter(Scan.target_id == target_filter)
    if q:
        query = query.filter(Target.name.ilike(f"%{q}%") | Target.base_url.ilike(f"%{q}%"))

    scan_list = query.order_by(Scan.created_at.desc()).all()
    all_targets = Target.query.order_by(Target.name.asc()).all()
    return render_template(
        "dashboard/scans.html",
        scans=scan_list,
        targets=all_targets,
        status_filter=status_filter,
        profile_filter=profile_filter,
        target_filter=target_filter,
        q=q,
    )


@dashboard_bp.route("/scans/compare")
@login_required
def scan_compare() -> Any:
    baseline_id = request.args.get("baseline", type=int)
    current_id = request.args.get("current", type=int)
    all_scans = Scan.query.order_by(Scan.created_at.desc()).all()

    comparison = None
    baseline_scan = db.session.get(Scan, baseline_id) if baseline_id else None
    current_scan = db.session.get(Scan, current_id) if current_id else None

    if baseline_scan and current_scan:
        comparison = compare_scans(baseline_scan, current_scan)

    return render_template(
        "dashboard/scan_compare.html",
        scans=all_scans,
        baseline_scan=baseline_scan,
        current_scan=current_scan,
        comparison=comparison,
    )


@dashboard_bp.route("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return render_template(
            "errors/error.html",
            status_code=404,
            title="Scan Not Found",
            message=f"Scan #{scan_id} does not exist.",
        ), 404

    endpoints = (
        Endpoint.query.filter_by(scan_id=scan.id).order_by(Endpoint.depth.asc(), Endpoint.id.asc()).all()
    )
    findings = (
        Finding.query.filter_by(scan_id=scan.id)
        .order_by(Finding.priority_score.desc())
        .all()
    )
    events = (
        ScanEvent.query.filter_by(scan_id=scan.id).order_by(ScanEvent.created_at.desc()).all()
    )
    intel_records = IntelligenceRecord.query.filter_by(scan_id=scan.id).all()
    ai_summary = (
        AIAnalysis.query.filter_by(scan_id=scan.id, scope_type="scan_summary")
        .order_by(AIAnalysis.created_at.desc())
        .first()
    )

    return render_template(
        "dashboard/scan_detail.html",
        scan=scan,
        endpoints=endpoints,
        findings=findings,
        events=events,
        intel_records=intel_records,
        ai_summary=ai_summary,
    )


@dashboard_bp.route("/scans/<int:scan_id>/cancel", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def scan_cancel_post(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is not None:
        cancel_scan(scan)
        flash(f"Cancellation requested for Scan #{scan_id}.", "info")
    return redirect(url_for("dashboard.scan_detail", scan_id=scan_id))


@dashboard_bp.route("/scans/<int:scan_id>/delete", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def scan_delete_post(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is not None:
        db.session.delete(scan)
        db.session.commit()
        flash(f"Scan #{scan_id} deleted.", "info")
    return redirect(url_for("dashboard.scans"))


@dashboard_bp.route("/scans/<int:scan_id>/summary", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def scan_summary_post(scan_id: int) -> Any:
    scan = db.session.get(Scan, scan_id)
    if scan is not None:
        ai_service = current_app.extensions["ai_service"]
        ai_service.generate_scan_summary(scan, persist=True)
        flash("Executive summary generated.", "success")
    return redirect(url_for("dashboard.scan_detail", scan_id=scan_id))


@dashboard_bp.route("/findings")
@login_required
def findings() -> Any:
    severity_filter = (request.args.get("severity") or "").strip()
    category_filter = (request.args.get("category") or "").strip()
    status_filter = (request.args.get("validation_status") or "").strip()
    q = (request.args.get("q") or "").strip()
    page = request.args.get("page", default=1, type=int)

    query = Finding.query
    if severity_filter:
        query = query.filter(Finding.severity == severity_filter)
    if category_filter:
        query = query.filter(Finding.category == category_filter)
    if status_filter:
        query = query.filter(Finding.validation_status == status_filter)
    if q:
        query = query.filter(
            Finding.title.ilike(f"%{q}%")
            | Finding.endpoint_url.ilike(f"%{q}%")
            | Finding.cwe_id.ilike(f"%{q}%")
        )

    pagination = query.order_by(Finding.priority_score.desc(), Finding.id.desc()).paginate(
        page=max(1, page), per_page=20, error_out=False
    )

    grouped: dict[str, list[Finding]] = {}
    for item in pagination.items:
        grouped.setdefault(item.severity, []).append(item)

    return render_template(
        "dashboard/findings.html",
        pagination=pagination,
        grouped_findings=grouped,
        severity_filter=severity_filter,
        category_filter=category_filter,
        status_filter=status_filter,
        q=q,
        severities=[s.value for s in Severity],
        validation_statuses=[v.value for v in ValidationStatus],
    )


@dashboard_bp.route("/findings/<int:finding_id>")
@login_required
def finding_detail(finding_id: int) -> Any:
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return render_template(
            "errors/error.html",
            status_code=404,
            title="Finding Not Found",
            message=f"Finding #{finding_id} does not exist.",
        ), 404

    latest_ai = (
        AIAnalysis.query.filter_by(finding_id=finding.id, scope_type="finding")
        .order_by(AIAnalysis.created_at.desc())
        .first()
    )
    intel_records = IntelligenceRecord.query.filter_by(scan_id=finding.scan_id).all()
    return render_template(
        "dashboard/finding_detail.html",
        finding=finding,
        latest_ai=latest_ai,
        intel_records=intel_records,
        validation_statuses=[v.value for v in ValidationStatus],
    )


@dashboard_bp.route("/findings/<int:finding_id>/analyze", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def finding_analyze_post(finding_id: int) -> Any:
    finding = db.session.get(Finding, finding_id)
    if finding is not None:
        ai_service = current_app.extensions["ai_service"]
        ai_service.generate_finding_analysis(finding, persist=True)
        flash("Explanation generated without altering scanner validation status.", "success")
    return redirect(url_for("dashboard.finding_detail", finding_id=finding_id))


@dashboard_bp.route("/findings/<int:finding_id>/review", methods=["POST"])
@role_required(UserRole.ADMINISTRATOR, UserRole.ANALYST)
def finding_review_post(finding_id: int) -> Any:
    finding = db.session.get(Finding, finding_id)
    if finding is not None:
        new_status = request.form.get("validation_status") or finding.validation_status
        try:
            finding.validation_status = ValidationStatus(new_status).value
        except ValueError:
            flash("Invalid validation status selected.", "error")
            return redirect(url_for("dashboard.finding_detail", finding_id=finding_id))
        finding.is_false_positive = bool(request.form.get("is_false_positive"))
        finding.manual_review_notes = (request.form.get("manual_review_notes") or "")[:2000]
        db.session.commit()
        flash("Manual review status saved.", "success")
    return redirect(url_for("dashboard.finding_detail", finding_id=finding_id))


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page() -> Any:
    settings = current_app.config["VULNDRISHTI_SETTINGS"]
    ti_service = current_app.extensions["threat_intel_service"]
    ai_service = current_app.extensions["ai_service"]

    if request.method == "POST":
        user = get_current_user()
        action = request.form.get("action") or ""
        if action == "test_provider":
            if user is None or not user.has_role(UserRole.ADMINISTRATOR, UserRole.ANALYST):
                flash("Insufficient role permissions to test providers.", "error")
                return redirect(url_for("dashboard.settings_page")), 403
            provider = request.form.get("provider_name") or ""
            ok, msg = ti_service.test_provider_connection(provider, ai_service=ai_service)
            flash(f"[{provider.upper()}] {msg}", "success" if ok else "warning")
            return redirect(url_for("dashboard.settings_page"))

        if action == "purge_retention":
            if user is None or not user.has_role(UserRole.ADMINISTRATOR):
                flash("Administrator role is required to run retention cleanup.", "error")
                return redirect(url_for("dashboard.settings_page")), 403
            deleted = enforce_data_retention(settings.data_retention_days)
            flash(
                f"Retention cleanup removed {deleted} scan(s) older than {settings.data_retention_days} days.",
                "info",
            )
            return redirect(url_for("dashboard.settings_page"))

    configs = IntegrationConfig.query.order_by(IntegrationConfig.id.asc()).all()
    return render_template(
        "dashboard/settings.html",
        configs=configs,
        settings=settings,
        ai_active_provider=ai_service.active_provider_name,
    )
