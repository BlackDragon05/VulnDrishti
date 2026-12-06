"""Safe active check suite registry."""

from app.scanner.checks.active.csrf import SafeCSRFCheck
from app.scanner.checks.active.sqli import SafeSQLiCheck
from app.scanner.checks.active.xss import SafeReflectedXSSCheck

ACTIVE_CHECKS = (
    SafeSQLiCheck,
    SafeReflectedXSSCheck,
    SafeCSRFCheck,
)

__all__ = [
    "ACTIVE_CHECKS",
    "SafeCSRFCheck",
    "SafeReflectedXSSCheck",
    "SafeSQLiCheck",
]
