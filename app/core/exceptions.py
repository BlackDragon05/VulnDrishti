"""Domain-specific exceptions for VulnDrishti."""

from __future__ import annotations


class VulnDrishtiError(Exception):
    """Base exception for all VulnDrishti application and scanner errors."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str | None = None):
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code


class ConfigError(VulnDrishtiError):
    """Raised when configuration fails validation."""

    status_code = 500
    error_code = "config_error"


class AuthorizationError(VulnDrishtiError):
    """Raised when authorization acknowledgement or user permissions are missing."""

    status_code = 403
    error_code = "authorization_required"


class ScopeViolationError(VulnDrishtiError):
    """Raised when a URL, host, port, IP, or redirect violates the active ScopePolicy."""

    status_code = 400
    error_code = "scope_violation"


class HttpClientSafetyError(VulnDrishtiError):
    """Raised when an HTTP request violates safety bounds (size, timeout, instability)."""

    status_code = 502
    error_code = "http_safety_error"


class BudgetExceededError(VulnDrishtiError):
    """Raised when a scan exceeds its request or duration budget."""

    status_code = 429
    error_code = "budget_exceeded"


class ScanCancelledError(VulnDrishtiError):
    """Raised when an operator cancels a running scan."""

    status_code = 499
    error_code = "scan_cancelled"


class PathSecurityError(VulnDrishtiError):
    """Raised when a file access path fails traversal checks."""

    status_code = 400
    error_code = "invalid_path"


class IntegrationError(VulnDrishtiError):
    """Raised when an external intelligence provider returns an error or times out."""

    status_code = 502
    error_code = "integration_error"


class AIProviderError(VulnDrishtiError):
    """Raised when an AI explanation provider fails or emits invalid output."""

    status_code = 502
    error_code = "ai_provider_error"
