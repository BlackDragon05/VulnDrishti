"""Core enumerations used across VulnDrishti scanner, models, API, and UI."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    """Qualitative finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        """Numeric sort rank (higher = more severe)."""
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }
        return order[self]


class Confidence(StrEnum):
    """Confidence in technical evidence supporting a finding."""

    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def score(self) -> float:
        """Deterministic multiplier for prioritization (not severity)."""
        weights = {
            Confidence.CONFIRMED: 1.0,
            Confidence.HIGH: 0.85,
            Confidence.MEDIUM: 0.6,
            Confidence.LOW: 0.35,
        }
        return weights[self]


class ValidationStatus(StrEnum):
    """Verification state of a finding."""

    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"
    NOT_TESTED = "not_tested"
    NEEDS_MANUAL_REVIEW = "needs_manual_review"


class ScanStatus(StrEnum):
    """Lifecycle status for a scan job."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"
    PAUSED = "paused"


class ScanProfile(StrEnum):
    """Profile controlling which scanner modules are allowed to execute."""

    PASSIVE = "passive"
    SAFE_ACTIVE = "safe_active"
    AUTHENTICATED_LAB = "authenticated_lab"
    CUSTOM = "custom"


class ScopeMode(StrEnum):
    """Network boundary enforcement mode."""

    AUTHORIZED_REMOTE = "authorized_remote"
    LOCAL_LAB = "local_lab"


class FindingCategory(StrEnum):
    """Canonical finding categories mapped to OWASP & CWE references."""

    SECURITY_HEADERS = "security_headers"
    TRANSPORT_TLS = "transport_tls"
    COOKIES = "cookies"
    INFORMATION_DISCLOSURE = "information_disclosure"
    CORS = "cors"
    HTTP_METHODS = "http_methods"
    WAF_CDN = "waf_cdn"
    TECHNOLOGY = "technology"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    CSRF = "csrf"
    ACCESS_CONTROL = "access_control"
    OPEN_REDIRECT = "open_redirect"
    SESSION_MANAGEMENT = "session_management"
    AUTHENTICATION = "authentication"
    API_SECURITY = "api_security"
    SSRF = "ssrf"
    PATH_TRAVERSAL = "path_traversal"
    INPUT_VALIDATION = "input_validation"
    THREAT_INTELLIGENCE = "threat_intelligence"
    OTHER = "other"


class UserRole(StrEnum):
    """User access control roles (single-user now, RBAC-ready)."""

    ADMINISTRATOR = "administrator"
    ANALYST = "analyst"
    VIEWER = "viewer"


class IntegrationAuthMode(StrEnum):
    """Authentication requirement for an external intelligence or AI provider."""

    NONE = "none"          # Public keyless service (e.g., crt.sh)
    OPTIONAL = "optional"  # Works without key; key increases rate limit (e.g., NVD)
    REQUIRED = "required"  # Requires API key when enabled (e.g., VirusTotal, Gemini)
