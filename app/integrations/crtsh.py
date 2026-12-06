"""crt.sh Certificate Transparency adapter (public keyless service — NO API key required)."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx

from app.core.enums import IntegrationAuthMode
from app.integrations.base import BaseIntegrationProvider, IntegrationLookupResult
from app.integrations.cache import TTLCache
from app.integrations.exceptions import ProviderResponseError

CRTSH_API_ENDPOINT = "https://crt.sh/"
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _normalize_candidate_name(raw_name: str) -> tuple[str, bool]:
    """Normalize a SAN/CN entry into (hostname, is_wildcard)."""
    cleaned = raw_name.strip().lower().rstrip(".")
    is_wildcard = cleaned.startswith("*.")
    if is_wildcard:
        cleaned = cleaned[2:]
    return cleaned, is_wildcard


def _parse_iso_date(raw_date: str | None) -> datetime | None:
    if not raw_date:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw_date[:19], fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


class CrtShProvider(BaseIntegrationProvider):
    """Certificate Transparency candidate discovery via crt.sh.

    crt.sh is a public CT log search service and does NOT issue or require an API key.
    All discovered hostnames are marked strictly as unverified candidates and are
    NEVER auto-crawled or auto-scanned without explicit scope approval.
    """

    provider_name = "crtsh"
    display_name = "crt.sh (Certificate Transparency)"
    category = "threat_intel"
    auth_mode = IntegrationAuthMode.NONE
    docs_url = "https://crt.sh/"
    rate_limit_note = "Conservative 0.5 req/s rate limit with TTL caching; public shared service."
    terms_notice = (
        "Public CT log records. Discovered hostnames are unverified candidates only "
        "and never expand scan scope automatically."
    )
    api_key_note = (
        "No API key required — crt.sh is a public keyless service and does not provide API keys."
    )

    def __init__(
        self,
        *,
        enabled: bool = True,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        rate_limit_rps: float = 0.5,
        max_results: int = 100,
        cache: TTLCache | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        # Intentionally accepts NO api_key parameter: crt.sh is keyless.
        super().__init__(
            enabled=enabled,
            api_key="",
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            rate_limit_rps=rate_limit_rps,
            cache=cache,
            transport=transport,
        )
        self._max_results = max(1, max_results)

    def lookup_domain(self, base_domain: str) -> IntegrationLookupResult:
        """Query CT logs for an authorized base domain and return unverified candidates."""
        domain = base_domain.strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(domain)
            raise ProviderResponseError("crt.sh domain lookup requires a DNS domain, not an IP.")
        except ValueError:
            pass

        if not _DOMAIN_RE.match(domain):
            raise ProviderResponseError(f"Invalid base domain for crt.sh lookup: {base_domain!r}")

        cache_key = f"crtsh:domain:{domain}:{self._max_results}"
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

        params = {"q": f"%.{domain}", "output": "json"}
        payload = self._http_get_json(CRTSH_API_ENDPOINT, params=params)
        if not isinstance(payload, list):
            raise ProviderResponseError("crt.sh response was not a JSON array.")

        now = datetime.now(UTC)
        candidates: dict[str, dict[str, Any]] = {}

        for row in payload:
            if not isinstance(row, dict):
                continue
            issuer = str(row.get("issuer_name") or "")[:160]
            not_before = str(row.get("not_before") or "")
            not_after = str(row.get("not_after") or "")
            expiry_dt = _parse_iso_date(not_after)
            is_expired = bool(expiry_dt and expiry_dt < now)

            raw_names: list[str] = []
            if row.get("common_name"):
                raw_names.append(str(row["common_name"]))
            if row.get("name_value"):
                raw_names.extend(str(row["name_value"]).splitlines())

            for raw_name in raw_names:
                host, is_wildcard = _normalize_candidate_name(raw_name)
                if not host or (host != domain and not host.endswith(f".{domain}")):
                    continue
                if host not in candidates:
                    if len(candidates) >= self._max_results:
                        continue
                    candidates[host] = {
                        "hostname": host,
                        "is_wildcard": is_wildcard,
                        "is_expired": is_expired,
                        "issuer": issuer,
                        "not_before": not_before,
                        "not_after": not_after,
                        "status": "discovered_candidate",
                        "verified_live": False,
                        "auto_scan_allowed": False,
                    }
                else:
                    # Prefer marking non-expired if any active cert includes this hostname.
                    if not is_expired:
                        candidates[host]["is_expired"] = False

        sorted_candidates = [candidates[k] for k in sorted(candidates)]
        source_url = f"{CRTSH_API_ENDPOINT}?{urlencode(params)}"
        result = IntegrationLookupResult(
            provider=self.provider_name,
            indicator_type="domain",
            indicator_value=domain,
            match_confidence="informational",
            source_url=source_url,
            retrieved_at=self.now_iso(),
            data={
                "base_domain": domain,
                "candidate_count": len(sorted_candidates),
                "candidates": sorted_candidates,
                "auto_scan_allowed": False,
                "note": (
                    "Candidates come from historical/active CT logs and are NOT verified live hosts. "
                    "Never auto-crawl or auto-scan without explicit scope approval."
                ),
            },
        )
        self._cache.set(cache_key, result)
        return result

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._ensure_ready()
            payload = self._http_get_json(
                CRTSH_API_ENDPOINT,
                params={"q": "example.com", "output": "json"},
            )
            if isinstance(payload, list):
                return True, "crt.sh CT log endpoint reachable (no API key required)."
            return False, "crt.sh returned unexpected payload format."
        except Exception as exc:
            return False, str(exc)
