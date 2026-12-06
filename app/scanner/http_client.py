"""Single controlled HTTP client enforcing scope, rate, budget, size, and cancellation."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.core.exceptions import (
    BudgetExceededError,
    HttpClientSafetyError,
    ScanCancelledError,
)
from app.core.scope import ScopePolicy, ValidatedDestination
from app.core.security import redact_secrets

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SafeHttpResponse:
    """Bounded, sanitized HTTP response returned by SafeHttpClient."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    content: bytes
    text: str
    elapsed_ms: float
    redirect_chain: tuple[str, ...] = field(default_factory=tuple)


class SafeHttpClient:
    """Centralized httpx wrapper; the ONLY network path allowed for scanner modules."""

    def __init__(
        self,
        scope_policy: ScopePolicy,
        *,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        max_redirects: int = 5,
        rate_limit_rps: float = 2.0,
        max_concurrency: int = 2,
        request_budget: int = 250,
        max_duration_seconds: float = 600.0,
        max_consecutive_instability: int = 6,
        user_agent: str = "VulnDrishti/0.1.0 (+authorized-security-assessment)",
        cancellation_event: threading.Event | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._scope = scope_policy
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._max_redirects = max_redirects
        self._min_interval = (1.0 / rate_limit_rps) if rate_limit_rps > 0 else 0.0
        self._semaphore = threading.BoundedSemaphore(max(1, max_concurrency))
        self._request_budget = max(1, request_budget)
        self._max_duration_seconds = max(1.0, max_duration_seconds)
        self._max_consecutive_instability = max(2, max_consecutive_instability)
        self._user_agent = user_agent
        self._cancel_event = cancellation_event or threading.Event()
        self._start_monotonic = time.monotonic()

        self._lock = threading.Lock()
        self._requests_sent = 0
        self._last_host_request: dict[str, float] = {}
        self._consecutive_instability = 0

        # Disable automatic redirects so every single hop is revalidated by ScopePolicy.
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"User-Agent": self._user_agent},
            transport=transport,
        )

    @property
    def requests_sent(self) -> int:
        with self._lock:
            return self._requests_sent

    @property
    def remaining_budget(self) -> int:
        with self._lock:
            return max(0, self._request_budget - self._requests_sent)

    @property
    def scope_policy(self) -> ScopePolicy:
        return self._scope

    def cancel(self) -> None:
        """Signal cooperative cancellation."""
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def _check_preconditions(self) -> None:
        if self._cancel_event.is_set():
            raise ScanCancelledError("Scan cancelled by operator.")
        elapsed = time.monotonic() - self._start_monotonic
        if elapsed > self._max_duration_seconds:
            raise BudgetExceededError(
                f"Maximum scan duration ({self._max_duration_seconds}s) exceeded."
            )

    def _reserve_request_slot(self, host: str) -> None:
        with self._lock:
            if self._requests_sent >= self._request_budget:
                raise BudgetExceededError(
                    f"Scan request budget ({self._request_budget}) exhausted."
                )
            self._requests_sent += 1

            now = time.monotonic()
            last_time = self._last_host_request.get(host, 0.0)
            wait_seconds = self._min_interval - (now - last_time)
            if wait_seconds > 0:
                self._last_host_request[host] = now + wait_seconds
            else:
                self._last_host_request[host] = now
                wait_seconds = 0.0

        if wait_seconds > 0:
            # Wake early if cancelled during rate-limit backoff.
            if self._cancel_event.wait(timeout=wait_seconds):
                raise ScanCancelledError("Scan cancelled during rate-limit delay.")

    def _record_status(self, status_code: int) -> None:
        with self._lock:
            if status_code == 429 or status_code >= 500:
                self._consecutive_instability += 1
                if self._consecutive_instability >= self._max_consecutive_instability:
                    raise HttpClientSafetyError(
                        "Auto-paused due to repeated target instability "
                        f"({self._consecutive_instability} consecutive 429/5xx responses)."
                    )
            else:
                self._consecutive_instability = 0

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        data: dict[str, str] | str | None = None,
    ) -> SafeHttpResponse:
        """Execute a strictly scoped, bounded HTTP request with redirect revalidation."""
        normalized_method = method.upper().strip()
        if normalized_method not in {"GET", "HEAD", "OPTIONS", "POST"}:
            raise HttpClientSafetyError(f"HTTP method {normalized_method!r} is not permitted.")

        redirect_chain: list[str] = []
        current_url = url
        current_method = normalized_method
        current_params = params
        current_data = data

        for hop in range(self._max_redirects + 1):
            self._check_preconditions()
            validated: ValidatedDestination = self._scope.validate_url(
                current_url, resolve_dns=True
            )
            self._reserve_request_slot(validated.host)

            safe_url_log = redact_secrets(validated.normalized_url)
            logger.debug("SafeHttpClient %s %s (hop=%d)", current_method, safe_url_log, hop)

            start = time.monotonic()
            with self._semaphore:
                self._check_preconditions()
                try:
                    with self._client.stream(
                        current_method,
                        validated.normalized_url,
                        params=current_params,
                        headers=headers,
                        cookies=cookies,
                        data=current_data,
                    ) as resp:
                        content_length_hdr = resp.headers.get("content-length")
                        if content_length_hdr and content_length_hdr.isdigit():
                            if int(content_length_hdr) > self._max_response_bytes:
                                raise HttpClientSafetyError(
                                    f"Response Content-Length {content_length_hdr} exceeds "
                                    f"max limit {self._max_response_bytes} bytes."
                                )

                        chunks: list[bytes] = []
                        total_bytes = 0
                        for chunk in resp.iter_bytes():
                            self._check_preconditions()
                            total_bytes += len(chunk)
                            if total_bytes > self._max_response_bytes:
                                raise HttpClientSafetyError(
                                    f"Response exceeded max size ({self._max_response_bytes} bytes)."
                                )
                            chunks.append(chunk)
                        body = b"".join(chunks)
                        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                        status_code = resp.status_code
                        encoding = resp.encoding or "utf-8"
                except (ScanCancelledError, BudgetExceededError, HttpClientSafetyError):
                    raise
                except httpx.TimeoutException as exc:
                    raise HttpClientSafetyError(
                        f"Request timed out after {self._timeout_seconds}s: {safe_url_log}"
                    ) from exc
                except httpx.HTTPError as exc:
                    raise HttpClientSafetyError(
                        f"HTTP transport error for {safe_url_log}: {redact_secrets(str(exc))}"
                    ) from exc

            elapsed_ms = (time.monotonic() - start) * 1000.0
            self._record_status(status_code)

            if status_code in {301, 302, 303, 307, 308}:
                location = resp_headers.get("location")
                if not location:
                    break
                if hop >= self._max_redirects:
                    raise HttpClientSafetyError(
                        f"Exceeded maximum redirects ({self._max_redirects})."
                    )
                next_url = urljoin(validated.normalized_url, location.strip())
                # Validate next_url immediately so out-of-scope redirects fail fast!
                self._scope.validate_url(next_url, resolve_dns=True)
                redirect_chain.append(validated.normalized_url)
                current_url = next_url
                if status_code in {301, 302, 303} and current_method == "POST":
                    current_method = "GET"
                    current_data = None
                current_params = None
                continue

            decoded_text = body.decode(encoding, errors="replace")
            return SafeHttpResponse(
                url=url,
                final_url=validated.normalized_url,
                status_code=status_code,
                headers=resp_headers,
                content=body,
                text=decoded_text,
                elapsed_ms=round(elapsed_ms, 2),
                redirect_chain=tuple(redirect_chain),
            )

        # Should not reach here unless a 3xx lacked Location header.
        decoded_text = body.decode(encoding, errors="replace")
        return SafeHttpResponse(
            url=url,
            final_url=validated.normalized_url,
            status_code=status_code,
            headers=resp_headers,
            content=body,
            text=decoded_text,
            elapsed_ms=round(elapsed_ms, 2),
            redirect_chain=tuple(redirect_chain),
        )

    def get(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> SafeHttpResponse:
        return self.request("GET", url, params=params, headers=headers, cookies=cookies)

    def options(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> SafeHttpResponse:
        return self.request("OPTIONS", url, headers=headers)
