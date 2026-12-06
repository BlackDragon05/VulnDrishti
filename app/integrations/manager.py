"""Integration manager orchestrating NVD, crt.sh, and VirusTotal safely."""

from __future__ import annotations

import logging
from typing import Any

from app.config import RuntimeSettings
from app.integrations.base import BaseIntegrationProvider, IntegrationLookupResult, ProviderDescriptor
from app.integrations.cache import TTLCache
from app.integrations.crtsh import CrtShProvider
from app.integrations.exceptions import IntegrationError
from app.integrations.nvd import NvdProvider
from app.integrations.virustotal import VirusTotalProvider

logger = logging.getLogger(__name__)


class IntegrationManager:
    """Coordinates optional threat-intelligence providers with shared cache and error isolation."""

    def __init__(self, settings: RuntimeSettings) -> None:
        self._cache = TTLCache(default_ttl_seconds=settings.integration_cache_ttl_seconds)
        self.nvd = NvdProvider(
            enabled=settings.nvd_enabled,
            api_key=settings.nvd_api_key,
            timeout_seconds=settings.integration_timeout_seconds,
            max_retries=settings.integration_max_retries,
            cache=self._cache,
        )
        self.crtsh = CrtShProvider(
            enabled=settings.crtsh_enabled,
            timeout_seconds=settings.integration_timeout_seconds,
            max_retries=settings.integration_max_retries,
            rate_limit_rps=settings.crtsh_rate_limit_rps,
            max_results=settings.crtsh_max_results,
            cache=self._cache,
        )
        self.virustotal = VirusTotalProvider(
            enabled=settings.virustotal_enabled,
            api_key=settings.virustotal_api_key,
            timeout_seconds=settings.integration_timeout_seconds,
            max_retries=settings.integration_max_retries,
            cache=self._cache,
        )
        self._providers: dict[str, BaseIntegrationProvider] = {
            "nvd": self.nvd,
            "crtsh": self.crtsh,
            "virustotal": self.virustotal,
        }

    def get_provider(self, name: str) -> BaseIntegrationProvider | None:
        return self._providers.get(name.strip().lower())

    def describe_all(self) -> list[ProviderDescriptor]:
        return [p.describe() for p in self._providers.values()]

    def test_connection(self, provider_name: str) -> tuple[bool, str]:
        provider = self.get_provider(provider_name)
        if provider is None:
            return False, f"Unknown provider: {provider_name}"
        return provider.test_connection()

    def safe_lookup_nvd(
        self, product: str, version: str = "", *, evidence_source: str = "banner"
    ) -> tuple[IntegrationLookupResult | None, str]:
        try:
            return (
                self.nvd.lookup_product(
                    product, version, evidence_source=evidence_source
                ),
                "",
            )
        except IntegrationError as exc:
            logger.info("NVD lookup skipped/degraded for %s: %s", product, exc)
            return None, str(exc)

    def safe_lookup_crtsh(self, base_domain: str) -> tuple[IntegrationLookupResult | None, str]:
        try:
            return self.crtsh.lookup_domain(base_domain), ""
        except IntegrationError as exc:
            logger.info("crt.sh lookup skipped/degraded for %s: %s", base_domain, exc)
            return None, str(exc)

    def safe_lookup_virustotal(
        self, indicator_type: str, value: str
    ) -> tuple[IntegrationLookupResult | None, str]:
        try:
            return self.virustotal.lookup_indicator(indicator_type, value), ""
        except IntegrationError as exc:
            logger.info("VirusTotal lookup skipped/degraded: %s", exc)
            return None, str(exc)

    def to_status_dicts(self) -> list[dict[str, Any]]:
        return [
            {
                "provider_name": d.provider_name,
                "display_name": d.display_name,
                "category": d.category,
                "enabled": d.enabled,
                "auth_mode": d.auth_mode.value,
                "requires_api_key": d.requires_api_key,
                "key_configured": d.key_configured,
                "rate_limit_note": d.rate_limit_note,
                "docs_url": d.docs_url,
                "terms_notice": d.terms_notice,
                "api_key_note": d.api_key_note,
            }
            for d in self.describe_all()
        ]
