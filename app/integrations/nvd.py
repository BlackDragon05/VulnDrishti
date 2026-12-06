"""NIST NVD API v2 adapter for CVE enrichment (API key optional)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx

from app.core.enums import IntegrationAuthMode
from app.integrations.base import BaseIntegrationProvider, IntegrationLookupResult
from app.integrations.cache import TTLCache
from app.integrations.exceptions import ProviderResponseError

NVD_API_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdProvider(BaseIntegrationProvider):
    """NIST NVD CVE lookup adapter supporting optional NVD_API_KEY."""

    provider_name = "nvd"
    display_name = "NIST NVD (CVE Intelligence)"
    category = "threat_intel"
    auth_mode = IntegrationAuthMode.OPTIONAL
    docs_url = "https://nvd.nist.gov/developers"
    rate_limit_note = "Without API key: 5 req / 30s; with NVD_API_KEY: 50 req / 30s."
    terms_notice = "Public U.S. government vulnerability database. Leads require local version confirmation."
    api_key_note = "Optional — works without a key at public rate limits; set NVD_API_KEY for higher throughput."

    def __init__(
        self,
        *,
        enabled: bool = True,
        api_key: str = "",
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        cache: TTLCache | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        # Conservative rate limit depending on whether optional API key is present.
        rps = 1.5 if api_key.strip() else 0.25
        super().__init__(
            enabled=enabled,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            rate_limit_rps=rps,
            cache=cache,
            transport=transport,
        )

    def lookup_product(
        self,
        product: str,
        version: str = "",
        *,
        evidence_source: str = "banner",
        max_results: int = 5,
    ) -> IntegrationLookupResult:
        """Search NVD CVEs for a technology name and optional version."""
        clean_product = product.strip()
        clean_version = version.strip()
        keyword = f"{clean_product} {clean_version}".strip()
        cache_key = f"nvd:kw:{keyword.lower()}:{max_results}"

        cached_res = self._cache.get(cache_key)
        if isinstance(cached_res, IntegrationLookupResult):
            return IntegrationLookupResult(
                provider=cached_res.provider,
                indicator_type=cached_res.indicator_type,
                indicator_value=cached_res.indicator_value,
                match_confidence=cached_res.match_confidence,
                source_url=cached_res.source_url,
                retrieved_at=cached_res.retrieved_at,
                data=cached_res.data,
                cached=True,
            )

        params = {
            "keywordSearch": keyword,
            "resultsPerPage": str(min(max(1, max_results), 20)),
        }
        headers = {"apiKey": self._api_key} if self._api_key else {}

        payload = self._http_get_json(NVD_API_ENDPOINT, params=params, headers=headers)
        if not isinstance(payload, dict) or "vulnerabilities" not in payload:
            raise ProviderResponseError("NVD response missing 'vulnerabilities' array.")

        cves: list[dict[str, Any]] = []
        raw_vulns = payload.get("vulnerabilities")
        if not isinstance(raw_vulns, list):
            raise ProviderResponseError("NVD 'vulnerabilities' field is not a list.")

        for entry in raw_vulns[:max_results]:
            cve_obj = entry.get("cve") if isinstance(entry, dict) else None
            if not isinstance(cve_obj, dict):
                continue
            cve_id = str(cve_obj.get("id") or "")
            if not cve_id:
                continue

            descriptions = cve_obj.get("descriptions") or []
            desc_text = ""
            for d in descriptions:
                if isinstance(d, dict) and d.get("lang") == "en":
                    desc_text = str(d.get("value") or "")[:300]
                    break

            cvss_score: float | None = None
            cvss_version = ""
            cvss_vector = ""
            metrics = cve_obj.get("metrics") or {}
            for metric_key, ver_label in (
                ("cvssMetricV31", "3.1"),
                ("cvssMetricV30", "3.0"),
                ("cvssMetricV2", "2.0"),
            ):
                metric_list = metrics.get(metric_key)
                if isinstance(metric_list, list) and metric_list:
                    cvss_data = (metric_list[0] or {}).get("cvssData") or {}
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = str(cvss_data.get("vectorString") or "")
                    cvss_version = ver_label
                    break

            cwe_ids: list[str] = []
            for weakness in cve_obj.get("weaknesses") or []:
                for wd in weakness.get("description") or []:
                    val = str(wd.get("value") or "")
                    if val.startswith("CWE-"):
                        cwe_ids.append(val)

            refs = [
                str(r.get("url") or "")
                for r in (cve_obj.get("references") or [])[:4]
                if isinstance(r, dict) and r.get("url")
            ]

            cves.append(
                {
                    "cve_id": cve_id,
                    "description": desc_text,
                    "cvss_version": cvss_version,
                    "cvss_score": cvss_score,
                    "cvss_vector": cvss_vector,
                    "cwe_ids": cwe_ids[:5],
                    "references": refs,
                }
            )

        # Match confidence strictly reflects evidence precision (banner-only is always low).
        if not clean_version or "banner" in evidence_source or "header" in evidence_source:
            match_confidence = "low"
        else:
            match_confidence = "medium"

        source_url = f"{NVD_API_ENDPOINT}?{urlencode(params)}"
        result = IntegrationLookupResult(
            provider=self.provider_name,
            indicator_type="technology_version",
            indicator_value=keyword,
            match_confidence=match_confidence,
            source_url=source_url,
            retrieved_at=self.now_iso(),
            data={
                "product": clean_product,
                "version": clean_version,
                "evidence_source": evidence_source,
                "total_results": int(payload.get("totalResults", len(cves))),
                "cves": cves,
                "disclaimer": (
                    "NVD CVE entries are informational leads only; banners never confirm vulnerability."
                ),
            },
        )
        self._cache.set(cache_key, result)
        return result

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._ensure_ready()
            headers = {"apiKey": self._api_key} if self._api_key else {}
            payload = self._http_get_json(
                NVD_API_ENDPOINT,
                params={"cveId": "CVE-2021-44228"},
                headers=headers,
            )
            if isinstance(payload, dict) and "vulnerabilities" in payload:
                mode = "authenticated key" if self._api_key else "unauthenticated public tier"
                return True, f"NVD API reachable ({mode})."
            return False, "NVD API returned an unexpected payload."
        except Exception as exc:
            return False, str(exc)
