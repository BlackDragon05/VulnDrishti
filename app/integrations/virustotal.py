"""VirusTotal API v3 adapter (requires VIRUSTOTAL_API_KEY; public API non-commercial only)."""

from __future__ import annotations

import base64
import ipaddress
import threading
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from app.core.enums import IntegrationAuthMode
from app.integrations.base import BaseIntegrationProvider, IntegrationLookupResult
from app.integrations.cache import TTLCache
from app.integrations.exceptions import ProviderRateLimitError, ProviderResponseError

VT_API_BASE = "https://www.virustotal.com/api/v3"


def _is_public_indicator(indicator_type: str, value: str) -> bool:
    """Reject private/loopback/local indicators so internal URLs or IPs are never leaked to VT."""
    val = value.strip().lower()
    if indicator_type == "ip":
        try:
            ip_obj = ipaddress.ip_address(val)
            return not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            )
        except ValueError:
            return False

    host = urlsplit(val).hostname if "://" in val else val
    if not host:
        return False
    host = host.lower().rstrip(".")
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(
        (".local", ".internal", ".localhost", ".test", ".invalid", ".example")
    ):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return _is_public_indicator("ip", str(ip_obj))
    except ValueError:
        return "." in host


class VirusTotalProvider(BaseIntegrationProvider):
    """VirusTotal API v3 reputation lookup adapter using x-apikey header strictly."""

    provider_name = "virustotal"
    display_name = "VirusTotal API v3"
    category = "threat_intel"
    auth_mode = IntegrationAuthMode.REQUIRED
    docs_url = "https://docs.virustotal.com/reference/overview"
    rate_limit_note = "Public API limits: ~4 requests/minute and 500 lookups/day (verify current limits)."
    terms_notice = (
        "Public VirusTotal API is strictly for non-commercial use. Never upload private files/URLs; "
        "reputation stats are third-party intelligence, not confirmed vulnerabilities."
    )
    api_key_note = "Required when enabled — supplied via backend VIRUSTOTAL_API_KEY env var (x-apikey header)."

    def __init__(
        self,
        *,
        enabled: bool = False,
        api_key: str = "",
        timeout_seconds: float = 10.0,
        max_retries: int = 1,
        daily_quota_limit: int = 500,
        cache: TTLCache | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        # 4 req/min ~= 1 req per 15s (or 0.067 rps). Keep configurable/non-blocking in mocked tests.
        super().__init__(
            enabled=enabled,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            rate_limit_rps=4.0 / 60.0 if transport is None else 100.0,
            cache=cache,
            transport=transport,
        )
        self._daily_limit = max(1, daily_quota_limit)
        self._quota_lock = threading.Lock()
        self._quota_day = datetime.now(UTC).date()
        self._daily_count = 0

    def _consume_daily_quota(self) -> None:
        with self._quota_lock:
            today = datetime.now(UTC).date()
            if today != self._quota_day:
                self._quota_day = today
                self._daily_count = 0
            if self._daily_count >= self._daily_limit:
                raise ProviderRateLimitError(
                    f"VirusTotal daily quota safeguard ({self._daily_limit}/day) reached."
                )
            self._daily_count += 1

    def lookup_indicator(self, indicator_type: str, value: str) -> IntegrationLookupResult:
        """Look up already-public domain, IP, or URL reputation via VirusTotal API v3."""
        itype = indicator_type.strip().lower()
        if itype not in {"domain", "ip", "url"}:
            raise ProviderResponseError(f"Unsupported VirusTotal indicator type: {indicator_type!r}")
        if not _is_public_indicator(itype, value):
            raise ProviderResponseError(
                "Refused to send non-public/local/private indicator to VirusTotal."
            )

        clean_val = value.strip()
        cache_key = f"vt:{itype}:{clean_val.lower()}"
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

        self._ensure_ready()
        self._consume_daily_quota()

        if itype == "domain":
            endpoint = f"{VT_API_BASE}/domains/{clean_val}"
        elif itype == "ip":
            endpoint = f"{VT_API_BASE}/ip_addresses/{clean_val}"
        else:
            url_id = base64.urlsafe_b64encode(clean_val.encode("utf-8")).decode("ascii").rstrip("=")
            endpoint = f"{VT_API_BASE}/urls/{url_id}"

        payload = self._http_get_json(
            endpoint,
            headers={"x-apikey": self._api_key, "Accept": "application/json"},
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise ProviderResponseError("VirusTotal response missing 'data' object.")

        attrs = payload["data"].get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        normalized_stats = {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }

        result = IntegrationLookupResult(
            provider=self.provider_name,
            indicator_type=itype,
            indicator_value=clean_val,
            match_confidence="informational",
            source_url=endpoint,
            retrieved_at=self.now_iso(),
            data={
                "stats": normalized_stats,
                "reputation": attrs.get("reputation", 0),
                "disclaimer": (
                    "Third-party VirusTotal reputation stats only; never confirms a vulnerability alone."
                ),
            },
        )
        self._cache.set(cache_key, result)
        return result

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._ensure_ready()
            payload = self._http_get_json(
                f"{VT_API_BASE}/domains/example.com",
                headers={"x-apikey": self._api_key, "Accept": "application/json"},
            )
            if isinstance(payload, dict) and "data" in payload:
                return True, "VirusTotal API v3 reachable and API key accepted."
            return False, "VirusTotal returned unexpected payload."
        except Exception as exc:
            return False, str(exc)
