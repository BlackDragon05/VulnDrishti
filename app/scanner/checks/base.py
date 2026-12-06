"""Base check interfaces shared across passive, active, and additional modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.scanner.crawler.models import CrawledPage, CrawlResult
from app.scanner.http_client import SafeHttpClient


@dataclass(frozen=True)
class RawFinding:
    """Raw finding produced by a check module prior to normalization and prioritization."""

    check_id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    validation_status: ValidationStatus
    endpoint_url: str
    description: str
    impact: str
    remediation: str
    evidence: dict[str, Any]
    parameter: str = ""
    method: str = "GET"
    cwe_id: str = ""
    cve_ids: tuple[str, ...] = field(default_factory=tuple)
    cvss_vector: str = ""
    cvss_score: float | None = None
    owasp_category: str = ""
    wstg_id: str = ""
    references: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class CheckContext:
    """Execution context passed by ScanOrchestrator to every check module."""

    target_url: str
    profile: ScanProfile
    http_client: SafeHttpClient
    crawl_result: CrawlResult
    pages: list[CrawledPage]
    auth_identities: list[dict[str, Any]] = field(default_factory=list)
    config_options: dict[str, Any] = field(default_factory=dict)
    observations: dict[str, Any] = field(default_factory=dict)

    def remaining_budget_for_check(self, check_budget: int) -> int:
        return min(check_budget, self.http_client.remaining_budget)


class BaseCheck(ABC):
    """Abstract base class for all VulnDrishti security check modules."""

    check_id: str = "base_check"
    name: str = "Base Check"
    category: FindingCategory = FindingCategory.OTHER
    mode: str = "passive"  # "passive" | "active" | "additional"
    required_profiles: frozenset[ScanProfile] = frozenset(
        {
            ScanProfile.PASSIVE,
            ScanProfile.SAFE_ACTIVE,
            ScanProfile.AUTHENTICATED_LAB,
            ScanProfile.CUSTOM,
        }
    )
    request_budget: int = 0

    def is_allowed_for_profile(self, profile: ScanProfile) -> bool:
        return profile in self.required_profiles

    @abstractmethod
    def run(self, context: CheckContext) -> list[RawFinding]:
        """Execute check safely within CheckContext and return raw findings."""
