"""Sanitized HTML, JSON, and PDF reporting plus fingerprint-based scan comparison."""

from __future__ import annotations

import base64
import io
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import render_template
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Image as RLImage
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.enums import Severity
from app.core.security import redact_secrets, safe_join_path, sanitize_evidence
from app.models.ai_analysis import AIAnalysis
from app.models.finding import Finding
from app.models.integration import IntelligenceRecord
from app.models.scan import Scan

POINT_IN_TIME_STATEMENT = (
    "Point-in-time assessment, not proof of complete security. Automated scanning covers only "
    "explicitly authorized scope and configured checks; findings marked Potential or Needs Manual "
    "Review require human validation."
)


_LOGO_PATH = Path(__file__).resolve().parent.parent / "static" / "img" / "vulndrishti-logo.png"


def _logo_data_uri() -> str:
    """Return base64 PNG data URI for standalone HTML reports."""
    if _LOGO_PATH.exists():
        b64 = base64.b64encode(_LOGO_PATH.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    return ""


def _severity_order(sev: str) -> int:
    try:
        return Severity(sev).rank
    except ValueError:
        return 0


def compare_scans(baseline_scan: Scan, current_scan: Scan) -> dict[str, Any]:
    """Compare two scans by finding fingerprint into new, resolved, and recurring buckets."""
    base_by_fp: dict[str, Finding] = {f.fingerprint: f for f in baseline_scan.findings}
    curr_by_fp: dict[str, Finding] = {f.fingerprint: f for f in current_scan.findings}

    base_fps = set(base_by_fp.keys())
    curr_fps = set(curr_by_fp.keys())

    new_findings = sorted(
        [curr_by_fp[fp] for fp in (curr_fps - base_fps)],
        key=lambda f: (_severity_order(f.severity), f.priority_score),
        reverse=True,
    )
    resolved_findings = sorted(
        [base_by_fp[fp] for fp in (base_fps - curr_fps)],
        key=lambda f: (_severity_order(f.severity), f.priority_score),
        reverse=True,
    )
    recurring_findings = sorted(
        [curr_by_fp[fp] for fp in (curr_fps & base_fps)],
        key=lambda f: (_severity_order(f.severity), f.priority_score),
        reverse=True,
    )

    return {
        "baseline_scan_id": baseline_scan.id,
        "current_scan_id": current_scan.id,
        "new": new_findings,
        "resolved": resolved_findings,
        "recurring": recurring_findings,
        "counts": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "recurring": len(recurring_findings),
        },
    }


def build_scan_export_dict(scan: Scan) -> dict[str, Any]:
    """Build a fully sanitized JSON-serializable scan report dictionary."""
    findings_sorted = sorted(
        scan.findings,
        key=lambda f: (_severity_order(f.severity), f.priority_score),
        reverse=True,
    )
    severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
    for f in findings_sorted:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    intel_records = IntelligenceRecord.query.filter_by(scan_id=scan.id).all()
    scan_ai_summary = (
        AIAnalysis.query.filter_by(scan_id=scan.id, scope_type="scan_summary")
        .order_by(AIAnalysis.created_at.desc())
        .first()
    )

    serialized_findings: list[dict[str, Any]] = []
    for f in findings_sorted:
        latest_ai = (
            AIAnalysis.query.filter_by(finding_id=f.id, scope_type="finding")
            .order_by(AIAnalysis.created_at.desc())
            .first()
        )
        serialized_findings.append(
            {
                "id": f.id,
                "fingerprint": f.fingerprint,
                "check_id": f.check_id,
                "title": redact_secrets(f.title),
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "validation_status": f.validation_status,
                "priority_score": f.priority_score,
                "priority_factors": f.priority_factors_json,
                "endpoint_url": redact_secrets(f.endpoint_url),
                "parameter": f.parameter,
                "method": f.method,
                "description": redact_secrets(f.description),
                "impact": redact_secrets(f.impact),
                "remediation": redact_secrets(f.remediation),
                "evidence": sanitize_evidence(f.evidence_json),
                "cwe_id": f.cwe_id,
                "cve_ids": f.cve_ids_json,
                "cvss_vector": f.cvss_vector,
                "cvss_score": f.cvss_score,
                "owasp_category": f.owasp_category,
                "wstg_id": f.wstg_id,
                "references": f.references_json,
                "ai_explanation": (
                    {
                        "label": "AI-generated" if latest_ai.provider != "offline_fallback" else "Rule-based Assistant",
                        "provider": latest_ai.provider,
                        "model": latest_ai.model,
                        "output": latest_ai.structured_output_json,
                    }
                    if latest_ai
                    else None
                ),
            }
        )

    return {
        "scanner": "VulnDrishti",
        "scanner_version": scan.scanner_version,
        "generated_at": datetime.now(UTC).isoformat(),
        "disclaimer": POINT_IN_TIME_STATEMENT,
        "scan": {
            "id": scan.id,
            "target_name": scan.target.name if scan.target else "",
            "target_url": scan.target.base_url if scan.target else "",
            "asset_criticality": scan.target.asset_criticality if scan.target else "medium",
            "data_sensitivity": scan.target.data_sensitivity if scan.target else "internal",
            "profile": scan.profile,
            "status": scan.status,
            "authorized_by": scan.authorized_by,
            "authorized_at": scan.authorized_at.isoformat() if scan.authorized_at else None,
            "scope": sanitize_evidence(scan.scope_json),
            "pages_crawled": scan.pages_crawled,
            "requests_sent": scan.requests_sent,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        "severity_counts": severity_counts,
        "executive_ai_summary": (
            {
                "label": "AI-generated"
                if scan_ai_summary.provider != "offline_fallback"
                else "Rule-based Assistant",
                "provider": scan_ai_summary.provider,
                "model": scan_ai_summary.model,
                "output": scan_ai_summary.structured_output_json,
            }
            if scan_ai_summary
            else None
        ),
        "external_intelligence": [
            {
                "provider": rec.provider,
                "indicator_type": rec.indicator_type,
                "indicator_value": rec.indicator_value,
                "match_confidence": rec.match_confidence,
                "source_url": rec.source_url,
                "retrieved_at": rec.retrieved_at.isoformat() if rec.retrieved_at else None,
                "summary": sanitize_evidence(rec.result_json),
            }
            for rec in intel_records
        ],
        "findings": serialized_findings,
    }


def render_html_report(scan: Scan) -> str:
    """Render standalone sanitized Jinja2 HTML security assessment report."""
    payload = build_scan_export_dict(scan)
    actionable = [f for f in payload["findings"] if f["severity"] != "informational"]
    informational = [f for f in payload["findings"] if f["severity"] == "informational"]
    return render_template(
        "reports/scan_report.html",
        report=payload,
        logo_data_uri=_logo_data_uri(),
        actionable_findings=actionable,
        informational_findings=informational,
    )


def render_pdf_report(scan: Scan) -> bytes:
    """Render sanitized assessment report to PDF bytes using pure-Python ReportLab."""
    payload = build_scan_export_dict(scan)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        title=f"VulnDrishti Security Report - Scan #{scan.id}",
        author="VulnDrishti",
    )
    styles = getSampleStyleSheet()
    story: list[Any] = []

    if _LOGO_PATH.exists():
        story.append(RLImage(str(_LOGO_PATH), width=48, height=55))
        story.append(Spacer(1, 6))
    story.append(Paragraph("VulnDrishti Security Assessment Report", styles["Title"]))
    story.append(Paragraph(POINT_IN_TIME_STATEMENT, styles["Italic"]))
    story.append(Spacer(1, 12))

    scan_meta = payload["scan"]
    meta_rows = [
        ["Target", f"{scan_meta['target_name']} ({scan_meta['target_url']})"],
        ["Asset Criticality", str(scan_meta["asset_criticality"]).title()],
        ["Data Sensitivity", str(scan_meta["data_sensitivity"]).title()],
        ["Scan ID / Profile", f"#{scan_meta['id']} / {scan_meta['profile']}"],
        ["Status", scan_meta["status"]],
        ["Authorized By", f"{scan_meta['authorized_by']} at {scan_meta['authorized_at']}"],
        ["Coverage", f"{scan_meta['pages_crawled']} pages crawled, {scan_meta['requests_sent']} requests"],
        ["Scanner Version", payload["scanner_version"]],
    ]
    meta_table = Table(meta_rows, colWidths=[140, 380])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 14))

    story.append(Paragraph("Severity Summary", styles["Heading2"]))
    sev_counts = payload["severity_counts"]
    sev_rows = [["Critical", "High", "Medium", "Low", "Informational"]]
    sev_rows.append(
        [
            str(sev_counts.get("critical", 0)),
            str(sev_counts.get("high", 0)),
            str(sev_counts.get("medium", 0)),
            str(sev_counts.get("low", 0)),
            str(sev_counts.get("informational", 0)),
        ]
    )
    sev_table = Table(sev_rows, colWidths=[104, 104, 104, 104, 104])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]
        )
    )
    story.append(sev_table)
    story.append(Spacer(1, 14))

    story.append(Paragraph("Findings", styles["Heading2"]))
    if not payload["findings"]:
        story.append(Paragraph("No findings recorded for this scan.", styles["Normal"]))
    else:
        for item in payload["findings"][:60]:
            heading = (
                f"[{item['severity'].upper()} | {item['confidence']} | {item['validation_status']}] "
                f"{item['title']}"
            )
            story.append(Paragraph(heading, styles["Heading3"]))
            story.append(
                Paragraph(
                    f"<b>Endpoint:</b> {item['method']} {item['endpoint_url']} "
                    f"<b>CWE:</b> {item['cwe_id'] or 'N/A'} "
                    f"<b>Priority:</b> {item['priority_score']}/100",
                    styles["Normal"],
                )
            )
            story.append(Paragraph(f"<b>Impact:</b> {item['impact']}", styles["Normal"]))
            story.append(Paragraph(f"<b>Remediation:</b> {item['remediation']}", styles["Normal"]))
            if item.get("ai_explanation"):
                ai = item["ai_explanation"]
                story.append(
                    Paragraph(
                        f"<b>[{ai['label']}] Summary:</b> {ai['output'].get('summary', '')}",
                        styles["Normal"],
                    )
                )
            story.append(Spacer(1, 8))

    if payload["external_intelligence"]:
        story.append(Paragraph("External Threat Intelligence Provenance", styles["Heading2"]))
        for intel in payload["external_intelligence"]:
            story.append(
                Paragraph(
                    f"- {intel['provider'].upper()} ({intel['indicator_type']}: {intel['indicator_value']}) "
                    f"| Retrieved: {intel['retrieved_at']} | Source: {intel['source_url']}",
                    styles["Normal"],
                )
            )

    doc.build(story)
    return buf.getvalue()


def save_report_file(report_dir: Path, filename: str, content: bytes) -> Path:
    """Persist report artifact safely inside report_dir blocking path traversal."""
    report_dir.mkdir(parents=True, exist_ok=True)
    dest = safe_join_path(report_dir, filename)
    dest.write_bytes(content)
    return dest
