"""Passive check suite registry."""

from app.scanner.checks.passive.cookies import CookieSecurityCheck
from app.scanner.checks.passive.cors_methods import CorsAndMethodsCheck
from app.scanner.checks.passive.disclosure import InformationDisclosureCheck
from app.scanner.checks.passive.headers import SecurityHeadersCheck
from app.scanner.checks.passive.tech_fingerprint import TechnologyFingerprintCheck
from app.scanner.checks.passive.transport import TransportAndTLSCheck
from app.scanner.checks.passive.waf_cdn import WafCdnObservationCheck

PASSIVE_CHECKS = (
    SecurityHeadersCheck,
    TransportAndTLSCheck,
    CookieSecurityCheck,
    InformationDisclosureCheck,
    CorsAndMethodsCheck,
    WafCdnObservationCheck,
    TechnologyFingerprintCheck,
)

__all__ = [
    "PASSIVE_CHECKS",
    "CookieSecurityCheck",
    "CorsAndMethodsCheck",
    "InformationDisclosureCheck",
    "SecurityHeadersCheck",
    "TechnologyFingerprintCheck",
    "TransportAndTLSCheck",
    "WafCdnObservationCheck",
]
