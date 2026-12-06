"""External threat-intelligence integration exceptions."""

from __future__ import annotations

from app.core.exceptions import IntegrationError


class ProviderDisabledError(IntegrationError):
    """Raised when attempting to call a disabled provider."""


class ProviderAuthError(IntegrationError):
    """Raised when provider credentials are missing or rejected (401/403)."""


class ProviderRateLimitError(IntegrationError):
    """Raised when provider returns HTTP 429 or local quota is exhausted."""


class ProviderTimeoutError(IntegrationError):
    """Raised when provider request times out."""


class ProviderResponseError(IntegrationError):
    """Raised when provider returns malformed or unexpected payloads."""
