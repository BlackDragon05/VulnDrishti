"""Common provider interface with rate limiting, bounded retries, caching, and secret redaction."""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from app.core.enums import IntegrationAuthMode
from app.core.security import redact_secrets
from app.integrations.cache import TTLCache
from app.integrations.exceptions import (
    ProviderAuthError,
    ProviderDisabledError,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderTimeoutError,
)


@dataclass(frozen=True)
class ProviderDescriptor:
    """Non-secret metadata describing an external intelligence or AI provider."""

    provider_name: str
    display_name: str
    category: str
    enabled: bool
    auth_mode: IntegrationAuthMode
    requires_api_key: bool
    key_configured: bool
    rate_limit_note: str
    docs_url: str
    terms_notice: str = ""
    api_key_note: str = ""


@dataclass(frozen=True)
class IntegrationLookupResult:
    """Normalized intelligence output carrying provenance, timestamp, and confidence."""

    provider: str
    indicator_type: str
    indicator_value: str
    match_confidence: str
    source_url: str
    retrieved_at: str
    data: dict[str, Any] = field(default_factory=dict)
    cached: bool = False


class BaseIntegrationProvider(ABC):
    """Base adapter for external threat-intelligence providers."""

    provider_name: str = "base"
    display_name: str = "Base Provider"
    category: str = "threat_intel"
    auth_mode: IntegrationAuthMode = IntegrationAuthMode.REQUIRED
    docs_url: str = ""
    rate_limit_note: str = ""
    terms_notice: str = ""
    api_key_note: str = ""

    def __init__(
        self,
        *,
        enabled: bool = True,
        api_key: str = "",
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        rate_limit_rps: float = 1.0,
        cache: TTLCache | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._enabled = enabled
        self._api_key = api_key.strip()
        self._timeout = timeout_seconds
        self._max_retries = max(0, max_retries)
        self._min_interval = (1.0 / rate_limit_rps) if rate_limit_rps > 0 else 0.0
        self._cache = cache or TTLCache()
        self._transport = transport
        self._rate_lock = threading.Lock()
        self._last_call_ts = 0.0

    @property
    def requires_api_key(self) -> bool:
        return self.auth_mode == IntegrationAuthMode.REQUIRED

    @property
    def key_configured(self) -> bool:
        if self.auth_mode == IntegrationAuthMode.NONE:
            return False
        return bool(self._api_key)

    def describe(self) -> ProviderDescriptor:
        return ProviderDescriptor(
            provider_name=self.provider_name,
            display_name=self.display_name,
            category=self.category,
            enabled=self._enabled,
            auth_mode=self.auth_mode,
            requires_api_key=self.requires_api_key,
            key_configured=self.key_configured,
            rate_limit_note=self.rate_limit_note,
            docs_url=self.docs_url,
            terms_notice=self.terms_notice,
            api_key_note=self.api_key_note,
        )

    def _ensure_ready(self) -> None:
        if not self._enabled:
            raise ProviderDisabledError(f"{self.display_name} integration is disabled.")
        if self.auth_mode == IntegrationAuthMode.REQUIRED and not self._api_key:
            raise ProviderAuthError(
                f"{self.display_name} requires an API key in backend environment configuration."
            )

    def _wait_rate_limit(self) -> None:
        if self._min_interval <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            delta = now - self._last_call_ts
            wait = self._min_interval - delta
            if wait > 0:
                time.sleep(wait)
            self._last_call_ts = time.monotonic()

    def _http_get_json(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        """Perform bounded HTTP GET with retry/backoff on 429/5xx and secret-safe errors."""
        self._ensure_ready()
        last_exc: Exception | None = None

        for attempt in range(self._max_retries + 1):
            self._wait_rate_limit()
            try:
                with httpx.Client(
                    timeout=httpx.Timeout(self._timeout),
                    transport=self._transport,
                    follow_redirects=False,
                ) as client:
                    resp = client.get(url, params=params, headers=headers)
            except httpx.TimeoutException as exc:
                last_exc = ProviderTimeoutError(
                    f"{self.display_name} request timed out after {self._timeout}s."
                )
                if attempt < self._max_retries:
                    time.sleep(min(2.0, 0.25 * (2**attempt)))
                    continue
                raise last_exc from exc
            except httpx.HTTPError as exc:
                msg = redact_secrets(str(exc), extra_secrets=[self._api_key])
                raise ProviderResponseError(f"{self.display_name} transport error: {msg}") from exc

            if resp.status_code in {401, 403}:
                raise ProviderAuthError(
                    f"{self.display_name} rejected credentials or access (HTTP {resp.status_code})."
                )
            if resp.status_code == 429:
                if attempt < self._max_retries:
                    time.sleep(min(3.0, 0.4 * (2**attempt)))
                    continue
                raise ProviderRateLimitError(
                    f"{self.display_name} rate limit exceeded (HTTP 429)."
                )
            if resp.status_code >= 500:
                if attempt < self._max_retries:
                    time.sleep(min(2.0, 0.25 * (2**attempt)))
                    continue
                raise ProviderResponseError(
                    f"{self.display_name} upstream error (HTTP {resp.status_code})."
                )
            if resp.status_code >= 400:
                raise ProviderResponseError(
                    f"{self.display_name} returned unexpected status HTTP {resp.status_code}."
                )

            try:
                return resp.json()
            except ValueError as exc:
                raise ProviderResponseError(
                    f"{self.display_name} returned malformed JSON."
                ) from exc

        raise ProviderResponseError(f"{self.display_name} request failed.") from last_exc

    @staticmethod
    def now_iso() -> str:
        return datetime.now(UTC).isoformat()

    @abstractmethod
    def test_connection(self) -> tuple[bool, str]:
        """Run a minimal, non-invasive connectivity/auth check."""
