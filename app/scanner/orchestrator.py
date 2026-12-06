"""Pure-Python scan orchestrator independent of Flask request objects."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.enums import ScanProfile
from app.core.exceptions import (
    BudgetExceededError,
    HttpClientSafetyError,
    ScanCancelledError,
    ScopeViolationError,
)
from app.core.scope import ScopePolicy
from app.core.security import redact_secrets
from app.scanner.checks.active import ACTIVE_CHECKS
from app.scanner.checks.additional import ADDITIONAL_CHECKS
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding
from app.scanner.checks.passive import PASSIVE_CHECKS
from app.scanner.crawler import CrawlResult, ScopeRestrictedCrawler
from app.scanner.findings import FindingNormalizer, NormalizedFinding
from app.scanner.http_client import SafeHttpClient

logger = logging.getLogger(__name__)


@dataclass
class OrchestratorEvent:
    """Structured event produced during orchestration for DB ScanEvent persistence."""

    level: str
    event_type: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class OrchestratorProgress:
    """Progress snapshot emitted for UI/DB tracking."""

    progress: int
    pages_crawled: int
    queue_size: int
    requests_sent: int
    current_stage: str


@dataclass
class ScanExecutionResult:
    """Complete deterministic output of a ScanOrchestrator run."""

    crawl_result: CrawlResult
    findings: list[NormalizedFinding]
    events: list[OrchestratorEvent]
    observations: dict[str, Any]
    requests_sent: int
    stopped_reason: str = "completed"


class ScanOrchestrator:
    """Executes discovery, profile-gated checks, and normalization within ScopePolicy."""

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        profile: ScanProfile = ScanProfile.PASSIVE,
        enabled_check_ids: Sequence[str] | None = None,
        max_pages: int = 50,
        max_depth: int = 3,
        request_timeout_seconds: float = 10.0,
        max_redirects: int = 5,
        max_response_bytes: int = 2 * 1024 * 1024,
        rate_limit_rps: float = 2.0,
        max_concurrency: int = 2,
        request_budget: int = 250,
        max_duration_seconds: float = 600.0,
        user_agent: str = "VulnDrishti/0.1.0 (+authorized-security-assessment)",
        asset_criticality: str = "medium",
        data_sensitivity: str = "internal",
        scanner_version: str = "0.1.0",
        cancellation_event: threading.Event | None = None,
        transport: httpx.BaseTransport | None = None,
        auth_identities: list[dict[str, Any]] | None = None,
        config_options: dict[str, Any] | None = None,
    ) -> None:
        self._scope = scope_policy
        self._profile = profile
        self._enabled_check_ids = set(enabled_check_ids or [])
        self._max_pages = max_pages
        self._max_depth = max_depth
        self._timeout = request_timeout_seconds
        self._max_redirects = max_redirects
        self._max_response_bytes = max_response_bytes
        self._rate_limit_rps = rate_limit_rps
        self._max_concurrency = max_concurrency
        self._request_budget = request_budget
        self._max_duration = max_duration_seconds
        self._user_agent = user_agent
        self._asset_criticality = asset_criticality
        self._data_sensitivity = data_sensitivity
        self._scanner_version = scanner_version
        self._cancel_event = cancellation_event or threading.Event()
        self._transport = transport
        self._auth_identities = auth_identities or []
        self._config_options = dict(config_options or {})
        self._config_options.setdefault("scanner_version", scanner_version)

    def select_checks(self) -> list[BaseCheck]:
        """Instantiate only checks permitted by the active ScanProfile (and Custom filter)."""
        candidates: list[BaseCheck] = [cls() for cls in (*PASSIVE_CHECKS, *ACTIVE_CHECKS, *ADDITIONAL_CHECKS)]
        selected: list[BaseCheck] = []
        for chk in candidates:
            if not chk.is_allowed_for_profile(self._profile):
                continue
            if self._profile == ScanProfile.CUSTOM and self._enabled_check_ids:
                if chk.check_id not in self._enabled_check_ids:
                    continue
            selected.append(chk)
        return selected

    def run(
        self,
        target_url: str,
        *,
        progress_callback: Callable[[OrchestratorProgress], None] | None = None,
    ) -> ScanExecutionResult:
        """Run crawl -> selected checks -> finding normalization."""
        events: list[OrchestratorEvent] = []
        raw_findings: list[RawFinding] = []
        observations: dict[str, Any] = {}
        stopped_reason = "completed"

        def _emit_progress(pct: int, pages: int, qsize: int, reqs: int, stage: str) -> None:
            if progress_callback:
                progress_callback(
                    OrchestratorProgress(
                        progress=min(100, max(0, pct)),
                        pages_crawled=pages,
                        queue_size=qsize,
                        requests_sent=reqs,
                        current_stage=stage,
                    )
                )

        with SafeHttpClient(
            self._scope,
            timeout_seconds=self._timeout,
            max_response_bytes=self._max_response_bytes,
            max_redirects=self._max_redirects,
            rate_limit_rps=self._rate_limit_rps,
            max_concurrency=self._max_concurrency,
            request_budget=self._request_budget,
            max_duration_seconds=self._max_duration,
            user_agent=self._user_agent,
            cancellation_event=self._cancel_event,
            transport=self._transport,
        ) as http_client:
            crawler = ScopeRestrictedCrawler(
                http_client,
                max_pages=self._max_pages,
                max_depth=self._max_depth,
                max_duration_seconds=self._max_duration,
            )

            events.append(
                OrchestratorEvent(
                    level="info",
                    event_type="scan_started",
                    message=f"Starting {self._profile.value} assessment within approved scope.",
                    details={"scope": self._scope.to_dict()},
                )
            )
            _emit_progress(5, 0, 1, 0, "crawling")

            crawl_result = CrawlResult()
            try:
                crawl_result = crawler.crawl(
                    target_url,
                    progress_callback=lambda pages, q, reqs, _url: _emit_progress(
                        5 + min(45, int((pages / max(1, self._max_pages)) * 45)),
                        pages,
                        q,
                        reqs,
                        "crawling",
                    ),
                )
            except ScanCancelledError:
                stopped_reason = "cancelled"
                events.append(
                    OrchestratorEvent(
                        level="warning",
                        event_type="scan_cancelled",
                        message="Scan cancelled by operator during discovery.",
                    )
                )
                return ScanExecutionResult(
                    crawl_result=crawl_result,
                    findings=[],
                    events=events,
                    observations=observations,
                    requests_sent=http_client.requests_sent,
                    stopped_reason=stopped_reason,
                )
            except BudgetExceededError as exc:
                stopped_reason = "budget_exceeded"
                events.append(
                    OrchestratorEvent(
                        level="warning",
                        event_type="budget_exceeded",
                        message=str(exc),
                    )
                )

            for err in crawl_result.errors:
                events.append(
                    OrchestratorEvent(
                        level="warning",
                        event_type=err.event_type,
                        message=redact_secrets(err.reason),
                        details={"url": redact_secrets(err.url)},
                    )
                )

            if crawl_result.stopped_reason == "auto_paused_instability":
                stopped_reason = "paused"
                events.append(
                    OrchestratorEvent(
                        level="warning",
                        event_type="target_instability",
                        message="Crawler auto-paused after repeated 429/5xx responses.",
                    )
                )

            checks = self.select_checks()
            context = CheckContext(
                target_url=target_url,
                profile=self._profile,
                http_client=http_client,
                crawl_result=crawl_result,
                pages=crawl_result.pages,
                auth_identities=self._auth_identities,
                config_options=self._config_options,
                observations=observations,
            )

            total_checks = max(1, len(checks))
            for idx, chk in enumerate(checks):
                if self._cancel_event.is_set():
                    stopped_reason = "cancelled"
                    events.append(
                        OrchestratorEvent(
                            level="warning",
                            event_type="scan_cancelled",
                            message="Scan cancelled before completing all checks.",
                        )
                    )
                    break

                pct = 50 + int(((idx + 1) / total_checks) * 40)
                _emit_progress(
                    pct,
                    len(crawl_result.pages),
                    0,
                    http_client.requests_sent,
                    f"check:{chk.check_id}",
                )

                try:
                    found = chk.run(context)
                    raw_findings.extend(found)
                except ScanCancelledError:
                    stopped_reason = "cancelled"
                    events.append(
                        OrchestratorEvent(
                            level="warning",
                            event_type="scan_cancelled",
                            message=f"Scan cancelled during {chk.check_id}.",
                        )
                    )
                    break
                except BudgetExceededError as exc:
                    stopped_reason = "budget_exceeded"
                    events.append(
                        OrchestratorEvent(
                            level="warning",
                            event_type="budget_exceeded",
                            message=f"Budget limit reached during {chk.check_id}: {exc}",
                        )
                    )
                    break
                except (ScopeViolationError, HttpClientSafetyError) as exc:
                    events.append(
                        OrchestratorEvent(
                            level="warning",
                            event_type="check_safety_notice",
                            message=f"Safety boundary triggered in {chk.check_id}: {redact_secrets(str(exc))}",
                        )
                    )
                except Exception as exc:
                    # Failing optional module never crashes the overall scan.
                    logger.exception("Check module %s failed safely", chk.check_id)
                    events.append(
                        OrchestratorEvent(
                            level="error",
                            event_type="check_module_error",
                            message=f"Check module {chk.check_id} encountered an error: {type(exc).__name__}",
                        )
                    )

            normalizer = FindingNormalizer()
            externally_exposed = self._scope.scope_mode.value == "authorized_remote"
            normalized = normalizer.normalize_and_deduplicate(
                raw_findings,
                asset_criticality=self._asset_criticality,
                data_sensitivity=self._data_sensitivity,
                externally_exposed=externally_exposed,
            )
            _emit_progress(
                95,
                len(crawl_result.pages),
                0,
                http_client.requests_sent,
                "finalizing",
            )
            return ScanExecutionResult(
                crawl_result=crawl_result,
                findings=normalized,
                events=events,
                observations=observations,
                requests_sent=http_client.requests_sent,
                stopped_reason=stopped_reason,
            )
