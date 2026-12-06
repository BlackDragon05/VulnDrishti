"""Threat intelligence service mediating all external lookups and DB caching."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from app.core.enums import Confidence, FindingCategory, IntegrationAuthMode, Severity, ValidationStatus
from app.core.security import redact_secrets, sanitize_evidence
from app.extensions import db
from app.integrations.base import IntegrationLookupResult
from app.integrations.manager import IntegrationManager
from app.models.integration import IntegrationConfig, IntelligenceRecord
from app.scanner.checks.base import RawFinding
from app.scanner.findings import FindingNormalizer, NormalizedFinding

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ThreatIntelligenceService:
    """Coordinates NVD, crt.sh, and VirusTotal lookups with provenance and DB persistence."""

    def __init__(self, manager: IntegrationManager, cache_ttl_seconds: int = 3600) -> None:
        self._manager = manager
        self._cache_ttl = cache_ttl_seconds

    @property
    def manager(self) -> IntegrationManager:
        return self._manager

    def sync_provider_configs(self, ai_enabled: bool, ai_key_configured: bool, ai_model: str) -> None:
        """Upsert non-secret IntegrationConfig rows (never stores API keys!)."""
        descriptors = self._manager.describe_all()
        for desc in descriptors:
            row = IntegrationConfig.query.filter_by(provider_name=desc.provider_name).first()
            if row is None:
                row = IntegrationConfig(provider_name=desc.provider_name)
                db.session.add(row)
            row.display_name = desc.display_name
            row.category = desc.category
            row.enabled = desc.enabled
            row.auth_mode = desc.auth_mode.value
            row.key_configured = desc.key_configured
            row.rate_limit_note = desc.rate_limit_note
            row.docs_url = desc.docs_url
            row.terms_notice = desc.terms_notice
            if not desc.enabled:
                row.status = "disabled"
            elif desc.auth_mode == IntegrationAuthMode.REQUIRED and not desc.key_configured:
                row.status = "missing_key"
            elif row.status in {"disabled", "missing_key"}:
                row.status = "ready"

        # Also sync Gemini AI provider row (secretless boolean only).
        ai_row = IntegrationConfig.query.filter_by(provider_name="gemini").first()
        if ai_row is None:
            ai_row = IntegrationConfig(provider_name="gemini")
            db.session.add(ai_row)
        ai_row.display_name = f"Google Gemini AI ({ai_model})"
        ai_row.category = "ai"
        ai_row.enabled = ai_enabled
        ai_row.auth_mode = IntegrationAuthMode.REQUIRED.value
        ai_row.key_configured = ai_key_configured
        ai_row.rate_limit_note = "Optional AI explanation assistant; offline fallback works with 0 API calls."
        ai_row.docs_url = "https://ai.google.dev/gemini-api/docs"
        ai_row.terms_notice = (
            "Only sanitized finding metadata is sent; AI outputs never alter severity or scope."
        )
        if not ai_enabled:
            ai_row.status = "disabled"
        elif not ai_key_configured:
            ai_row.status = "missing_key"
        elif ai_row.status in {"disabled", "missing_key"}:
            ai_row.status = "ready"

        db.session.commit()

    def test_provider_connection(self, provider_name: str, ai_service: Any | None = None) -> tuple[bool, str]:
        """Run a safe minimal connection test and persist redacted status."""
        name = provider_name.strip().lower()
        row = IntegrationConfig.query.filter_by(provider_name=name).first()
        now = _utcnow()

        if name == "gemini" and ai_service is not None:
            ok, msg = ai_service.test_connection()
        else:
            ok, msg = self._manager.test_connection(name)

        clean_msg = redact_secrets(msg)
        if row is not None:
            row.last_checked_at = now
            if ok:
                row.last_success_at = now
                row.last_error = ""
                row.status = "healthy"
            else:
                row.last_error = clean_msg[:400]
                row.status = "error"
            db.session.commit()
        return ok, clean_msg

    def enrich_scan_results(
        self,
        *,
        scan_id: int,
        target_id: int,
        target_url: str,
        technologies: list[dict[str, Any]],
        asset_criticality: str = "medium",
        data_sensitivity: str = "internal",
        externally_exposed: bool = True,
    ) -> tuple[list[NormalizedFinding], list[dict[str, str]]]:
        """Run optional NVD, crt.sh, and VirusTotal lookups without ever failing the scan."""
        extra_raw: list[RawFinding] = []
        notes: list[dict[str, str]] = []

        # 1. NVD CVE leads for fingerprinted technologies carrying a version.
        for tech in technologies[:5]:
            name = str(tech.get("name") or "").strip()
            version = str(tech.get("version") or "").strip()
            ev_src = str(tech.get("evidence_source") or "banner")
            if not name or not version:
                continue
            res, err = self._manager.safe_lookup_nvd(name, version, evidence_source=ev_src)
            if err:
                notes.append({"provider": "nvd", "status": "skipped", "message": err})
                continue
            if res and res.data.get("cves"):
                self._persist_record(res, target_id=target_id, scan_id=scan_id)
                top_cves = res.data["cves"][:5]
                cve_ids = tuple(c["cve_id"] for c in top_cves)
                max_cvss = max(
                    (float(c["cvss_score"]) for c in top_cves if c.get("cvss_score") is not None),
                    default=None,
                )
                extra_raw.append(
                    RawFinding(
                        check_id=f"intel.nvd.{name.lower().replace(' ', '_')}",
                        title=f"NVD CVE leads for {name} {version} ({len(cve_ids)} match(es))",
                        category=FindingCategory.THREAT_INTELLIGENCE,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.LOW if res.match_confidence == "low" else Confidence.MEDIUM,
                        validation_status=ValidationStatus.INFORMATIONAL,
                        endpoint_url=target_url,
                        description=(
                            f"NVD returned CVE advisories matching '{name} {version}'. "
                            "These are external intelligence leads only; banner/version strings never confirm vulnerability."
                        ),
                        impact="Verify actual installed package patch level (e.g., distro backports) before treating as affected.",
                        remediation="Confirm exact package versions in your deployment manifest and apply vendor patches if applicable.",
                        evidence={
                            "provider": "nvd",
                            "match_confidence": res.match_confidence,
                            "source_url": res.source_url,
                            "retrieved_at": res.retrieved_at,
                            "banner_only": "banner" in ev_src or "header" in ev_src,
                            "cves": top_cves,
                        },
                        cve_ids=cve_ids,
                        cvss_score=max_cvss,
                    )
                )

        # 2. crt.sh candidate subdomain lookup for public domain targets (keyless).
        host = (urlsplit(target_url).hostname or "").lower()
        if host and "." in host and not host.endswith((".localhost", ".local", ".internal")):
            crt_res, crt_err = self._manager.safe_lookup_crtsh(host)
            if crt_err:
                notes.append({"provider": "crtsh", "status": "skipped", "message": crt_err})
            elif crt_res:
                self._persist_record(crt_res, target_id=target_id, scan_id=scan_id)
                cand_count = int(crt_res.data.get("candidate_count", 0))
                if cand_count > 0:
                    extra_raw.append(
                        RawFinding(
                            check_id="intel.crtsh.ct_candidates",
                            title=f"crt.sh discovered {cand_count} candidate hostname(s) (not verified or scanned)",
                            category=FindingCategory.THREAT_INTELLIGENCE,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.INFORMATIONAL,
                            endpoint_url=target_url,
                            description=(
                                "Certificate Transparency logs listed hostnames associated with this base domain. "
                                "Candidates are NOT verified live hosts and NEVER expand scan scope automatically."
                            ),
                            impact="Informational asset-discovery lead requiring explicit authorization before testing.",
                            remediation="Review candidate subdomains against asset inventory and decommission stale DNS/certs.",
                            evidence={
                                "provider": "crtsh",
                                "source_url": crt_res.source_url,
                                "retrieved_at": crt_res.retrieved_at,
                                "auto_scan_allowed": False,
                                "candidates_sample": crt_res.data.get("candidates", [])[:15],
                            },
                        )
                    )

            # 3. VirusTotal public domain reputation (only if enabled + key configured + public domain).
            vt_res, vt_err = self._manager.safe_lookup_virustotal("domain", host)
            if vt_err:
                notes.append({"provider": "virustotal", "status": "skipped", "message": vt_err})
            elif vt_res:
                self._persist_record(vt_res, target_id=target_id, scan_id=scan_id)
                stats = vt_res.data.get("stats") or {}
                extra_raw.append(
                    RawFinding(
                        check_id="intel.virustotal.reputation",
                        title="VirusTotal third-party domain reputation intelligence",
                        category=FindingCategory.THREAT_INTELLIGENCE,
                        severity=(
                            Severity.MEDIUM if stats.get("malicious", 0) > 0 else Severity.INFORMATIONAL
                        ),
                        confidence=Confidence.MEDIUM,
                        validation_status=ValidationStatus.INFORMATIONAL,
                        endpoint_url=target_url,
                        description=(
                            "Third-party reputation stats from VirusTotal API v3. Reputation intelligence "
                            "does not independently confirm a web application vulnerability."
                        ),
                        impact="Malicious/suspicious flags warrant manual review for phishing/compromise or false flags.",
                        remediation="Inspect domain DNS, redirects, and vendor reputation reports if flagged.",
                        evidence={
                            "provider": "virustotal",
                            "source_url": vt_res.source_url,
                            "retrieved_at": vt_res.retrieved_at,
                            "stats": stats,
                            "reputation": vt_res.data.get("reputation", 0),
                        },
                    )
                )

        normalizer = FindingNormalizer()
        normalized = normalizer.normalize_and_deduplicate(
            extra_raw,
            asset_criticality=asset_criticality,
            data_sensitivity=data_sensitivity,
            externally_exposed=externally_exposed,
        )
        return normalized, notes

    def _persist_record(
        self,
        res: IntegrationLookupResult,
        *,
        target_id: int | None = None,
        scan_id: int | None = None,
        finding_id: int | None = None,
    ) -> IntelligenceRecord:
        now = _utcnow()
        expires = now + timedelta(seconds=max(60, self._cache_ttl))
        rec = IntelligenceRecord(
            provider=res.provider,
            indicator_type=res.indicator_type,
            indicator_value=res.indicator_value[:500],
            target_id=target_id,
            scan_id=scan_id,
            finding_id=finding_id,
            match_confidence=res.match_confidence,
            result_json=sanitize_evidence(res.data, max_len=350),
            source_url=res.source_url[:1000],
            retrieved_at=now,
            expires_at=expires,
        )
        db.session.add(rec)
        db.session.commit()
        return rec
