"""Additional Phase 7 safe checks and controlled external-tool adapters."""

from app.scanner.checks.additional.external_tools import NucleiAdapter, OwaspZapAdapter
from app.scanner.checks.additional.idor import IDORCheck
from app.scanner.checks.additional.open_redirect import OpenRedirectCheck
from app.scanner.checks.additional.session_auth_api import SessionAuthApiCheck
from app.scanner.checks.additional.ssrf_traversal import SSRFTraversalAndInputHintsCheck

ADDITIONAL_CHECKS = (
    IDORCheck,
    OpenRedirectCheck,
    SessionAuthApiCheck,
    SSRFTraversalAndInputHintsCheck,
)

__all__ = [
    "ADDITIONAL_CHECKS",
    "IDORCheck",
    "NucleiAdapter",
    "OpenRedirectCheck",
    "OwaspZapAdapter",
    "SSRFTraversalAndInputHintsCheck",
    "SessionAuthApiCheck",
]
