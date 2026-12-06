"""Controlled adapters for OWASP ZAP and Nuclei (treats external outputs strictly as leads)."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - required for optional safe Nuclei adapter only
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.core.scope import ScopePolicy
from app.core.security import sanitize_evidence
from app.scanner.checks.base import RawFinding

_RISK_MAP = {
    "3": Severity.HIGH,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "2": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "1": Severity.LOW,
    "low": Severity.LOW,
    "0": Severity.INFORMATIONAL,
    "info": Severity.INFORMATIONAL,
    "informational": Severity.INFORMATIONAL,
}


@dataclass
class ControlledToolAdapterResult:
    """Result container from an external scanner cross-check adapter."""

    tool_name: str
    executed: bool
    findings: list[RawFinding]
    note: str = ""


class OwaspZapAdapter:
    """Controlled OWASP ZAP JSON API adapter enforcing ScopePolicy and lead-only validation."""

    def __init__(self, *, api_url: str = "", api_key: str = "", timeout: float = 10.0) -> None:
        self._api_url = api_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout

    def normalize_alerts(
        self,
        alerts: list[dict[str, Any]],
        scope_policy: ScopePolicy,
    ) -> list[RawFinding]:
        """Convert ZAP alerts inside approved scope into VulnDrishti lead findings."""
        normalized: list[RawFinding] = []
        for alert in alerts:
            url = str(alert.get("url") or "")
            if not url or not scope_policy.is_url_in_scope(url, resolve_dns=False):
                continue
            risk_key = str(alert.get("riskcode") or alert.get("risk") or "0").lower()
            sev = _RISK_MAP.get(risk_key, Severity.INFORMATIONAL)
            normalized.append(
                RawFinding(
                    check_id="external.owasp_zap",
                    title=f"[ZAP Lead] {str(alert.get('name') or alert.get('alert') or 'Observation')[:180]}",
                    category=FindingCategory.OTHER,
                    severity=sev,
                    confidence=Confidence.LOW,
                    validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    endpoint_url=url,
                    parameter=str(alert.get("param") or "")[:120],
                    method=str(alert.get("method") or "GET").upper(),
                    description=str(alert.get("desc") or "")[:600],
                    impact="External ZAP alert treated as an unverified lead subject to VulnDrishti validation.",
                    remediation=str(alert.get("solution") or "Review and validate manually.")[:600],
                    evidence=sanitize_evidence(
                        {
                            "source_tool": "owasp_zap",
                            "plugin_id": alert.get("pluginId", ""),
                            "cwe_id": alert.get("cweid", ""),
                            "risk_desc": alert.get("riskdesc", ""),
                            "lead_only": True,
                        }
                    ),
                    cwe_id=f"CWE-{alert['cweid']}" if alert.get("cweid") else "",
                )
            )
        return normalized

    def fetch_passive_alerts(
        self,
        target_url: str,
        scope_policy: ScopePolicy,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> ControlledToolAdapterResult:
        scope_policy.validate_url(target_url, resolve_dns=False)
        if not self._api_url:
            return ControlledToolAdapterResult(
                tool_name="owasp_zap",
                executed=False,
                findings=[],
                note="OWASP ZAP API URL not configured; adapter skipped.",
            )
        params: dict[str, str] = {"baseurl": target_url, "start": "0", "count": "50"}
        if self._api_key:
            params["apikey"] = self._api_key
        try:
            with httpx.Client(timeout=self._timeout, transport=transport) as client:
                resp = client.get(f"{self._api_url}/JSON/core/view/alerts/", params=params)
                resp.raise_for_status()
                payload = resp.json()
        except Exception as exc:
            return ControlledToolAdapterResult(
                tool_name="owasp_zap",
                executed=False,
                findings=[],
                note=f"ZAP adapter unavailable: {type(exc).__name__}",
            )

        alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
        findings = self.normalize_alerts(alerts, scope_policy)
        return ControlledToolAdapterResult(
            tool_name="owasp_zap",
            executed=True,
            findings=findings,
            note=f"Imported {len(findings)} scoped ZAP lead(s).",
        )


class NucleiAdapter:
    """Controlled Nuclei adapter restricted to reviewed safe template tags and target scope."""

    SAFE_TEMPLATE_TAGS = ("headers", "misconfig", "exposure")

    def normalize_jsonl(self, lines: list[str], scope_policy: ScopePolicy) -> list[RawFinding]:
        """Parse Nuclei JSONL output lines inside approved scope into lead findings."""
        findings: list[RawFinding] = []
        for raw_line in lines:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                item = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            matched_at = str(item.get("matched-at") or item.get("host") or "")
            if not matched_at or not scope_policy.is_url_in_scope(matched_at, resolve_dns=False):
                continue
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            sev = _RISK_MAP.get(str(info.get("severity") or "info").lower(), Severity.INFORMATIONAL)
            findings.append(
                RawFinding(
                    check_id=f"external.nuclei.{item.get('template-id', 'template')}",
                    title=f"[Nuclei Lead] {str(info.get('name') or item.get('template-id') or 'Finding')[:180]}",
                    category=FindingCategory.OTHER,
                    severity=sev,
                    confidence=Confidence.LOW,
                    validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    endpoint_url=matched_at,
                    description=str(info.get("description") or "Nuclei safe-template lead.")[:600],
                    impact="External template match requires confirmation under VulnDrishti validation rules.",
                    remediation="Validate configuration and apply recommended hardening.",
                    evidence=sanitize_evidence(
                        {
                            "source_tool": "nuclei",
                            "template_id": item.get("template-id", ""),
                            "tags": info.get("tags", []),
                            "lead_only": True,
                        }
                    ),
                )
            )
        return findings

    def run_safe_templates(
        self,
        target_url: str,
        scope_policy: ScopePolicy,
        *,
        timeout_seconds: int = 30,
    ) -> ControlledToolAdapterResult:
        validated = scope_policy.validate_url(target_url, resolve_dns=True)
        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin:
            return ControlledToolAdapterResult(
                tool_name="nuclei",
                executed=False,
                findings=[],
                note="Nuclei binary not installed on PATH; adapter skipped.",
            )

        cmd = [
            nuclei_bin,
            "-u",
            validated.normalized_url,
            "-tags",
            ",".join(self.SAFE_TEMPLATE_TAGS),
            "-severity",
            "info,low,medium",
            "-jsonl",
            "-silent",
            "-rl",
            "2",
        ]
        try:
            proc = subprocess.run(  # nosec B603  # noqa: S603 - fixed binary & validated URL, shell=False
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except Exception as exc:
            return ControlledToolAdapterResult(
                tool_name="nuclei",
                executed=False,
                findings=[],
                note=f"Nuclei execution skipped: {type(exc).__name__}",
            )

        findings = self.normalize_jsonl(proc.stdout.splitlines(), scope_policy)
        return ControlledToolAdapterResult(
            tool_name="nuclei",
            executed=True,
            findings=findings,
            note=f"Imported {len(findings)} scoped Nuclei safe-template lead(s).",
        )
