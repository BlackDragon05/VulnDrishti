"""Phase 3 security tests: ScopePolicy boundaries, SSRF/DNS-rebinding, and SafeHttpClient limits."""

from __future__ import annotations

import threading

import httpx
import pytest
from app.core.enums import ScanProfile, ScopeMode
from app.core.exceptions import (
    BudgetExceededError,
    HttpClientSafetyError,
    ScanCancelledError,
    ScopeViolationError,
)
from app.core.scope import ScopePolicy
from app.scanner.checks.active import ACTIVE_CHECKS
from app.scanner.http_client import SafeHttpClient
from app.scanner.orchestrator import ScanOrchestrator


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_url",
    [
        "https://evil.example.com/login",
        "http://sub.allowed.example.com/",  # subdomains disabled by default
        "https://allowed.example.com:8443/",  # port outside allowlist
        "ftp://allowed.example.com/file",
        "javascript:alert(1)",
        "https://user:pass@allowed.example.com/",
        "https://allowed.example.com@evil.com/",
        "https://allowed.example.com\\@evil.com/",
        "https://0177.0.0.1/",
        "https://0x7f000001/",
        "https://2130706433/",
        "https://127.1/",
        "https://allowed.example.com/logout",
        "https://allowed.example.com/account/delete",
        "https://allowed.example.com/checkout/payment",
    ],
)
def test_scope_policy_blocks_out_of_scope_tricky_and_excluded_urls(bad_url):
    policy = ScopePolicy.from_base_url(
        "https://allowed.example.com/",
        scope_mode=ScopeMode.AUTHORIZED_REMOTE,
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    with pytest.raises(ScopeViolationError):
        policy.validate_url(bad_url, resolve_dns=True)


@pytest.mark.security
@pytest.mark.parametrize(
    "internal_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.10",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ],
)
def test_remote_mode_blocks_private_loopback_and_metadata_ips(internal_ip):
    policy = ScopePolicy.from_base_url(
        "https://target.example.com/",
        scope_mode=ScopeMode.AUTHORIZED_REMOTE,
        dns_resolver=lambda _h, _p: [internal_ip],
    )
    with pytest.raises(ScopeViolationError):
        policy.validate_url("https://target.example.com/", resolve_dns=True)


@pytest.mark.security
def test_dns_rebinding_blocked_between_requests():
    responses = iter([["93.184.216.34"], ["169.254.169.254"]])

    def rebinding_resolver(_host: str, _port: int) -> list[str]:
        return next(responses)

    policy = ScopePolicy.from_base_url(
        "https://rebind.example.com/",
        scope_mode=ScopeMode.AUTHORIZED_REMOTE,
        dns_resolver=rebinding_resolver,
    )
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, text="ok"))

    with SafeHttpClient(policy, transport=transport, rate_limit_rps=100.0) as client:
        first = client.get("https://rebind.example.com/a")
        assert first.status_code == 200
        with pytest.raises(ScopeViolationError):
            client.get("https://rebind.example.com/b")


@pytest.mark.security
def test_redirect_to_out_of_scope_host_is_blocked():
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/bounce":
            return httpx.Response(302, headers={"Location": "https://attacker.example.com/steal"})
        return httpx.Response(200, text="should not reach")

    with SafeHttpClient(policy, transport=httpx.MockTransport(handler), rate_limit_rps=100.0) as client:
        with pytest.raises(ScopeViolationError):
            client.get("http://127.0.0.1:5050/bounce")


@pytest.mark.security
def test_local_lab_mode_requires_explicit_allowlist():
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["localhost"],  # 127.0.0.1 intentionally omitted
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )
    with pytest.raises(ScopeViolationError):
        policy.validate_url("http://127.0.0.1:5050/", resolve_dns=True)


@pytest.mark.security
def test_http_client_enforces_size_limit_budget_instability_and_cancellation():
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )

    # 1. Response size limit
    big_transport = httpx.MockTransport(lambda _r: httpx.Response(200, text="A" * 5000))
    with SafeHttpClient(policy, max_response_bytes=1024, transport=big_transport) as client:
        with pytest.raises(HttpClientSafetyError, match="exceeds|exceeded"):
            client.get("http://127.0.0.1:5050/")

    # 2. Request budget enforcement
    ok_transport = httpx.MockTransport(lambda _r: httpx.Response(200, text="ok"))
    with SafeHttpClient(policy, request_budget=2, rate_limit_rps=100.0, transport=ok_transport) as client:
        client.get("http://127.0.0.1:5050/1")
        client.get("http://127.0.0.1:5050/2")
        with pytest.raises(BudgetExceededError):
            client.get("http://127.0.0.1:5050/3")

    # 3. Auto-pause on repeated 5xx/429 instability
    err_transport = httpx.MockTransport(lambda _r: httpx.Response(503, text="busy"))
    with SafeHttpClient(
        policy, max_consecutive_instability=3, rate_limit_rps=100.0, transport=err_transport
    ) as client:
        client.get("http://127.0.0.1:5050/1")
        client.get("http://127.0.0.1:5050/2")
        with pytest.raises(HttpClientSafetyError, match="Auto-paused"):
            client.get("http://127.0.0.1:5050/3")

    # 4. Cooperative cancellation
    ev = threading.Event()
    ev.set()
    with SafeHttpClient(policy, cancellation_event=ev, transport=ok_transport) as client:
        with pytest.raises(ScanCancelledError):
            client.get("http://127.0.0.1:5050/")


@pytest.mark.security
def test_passive_profile_schedules_zero_active_checks():
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
    )
    orch = ScanOrchestrator(scope_policy=policy, profile=ScanProfile.PASSIVE)
    selected_ids = {c.check_id for c in orch.select_checks()}
    for active_cls in ACTIVE_CHECKS:
        assert active_cls.check_id not in selected_ids
