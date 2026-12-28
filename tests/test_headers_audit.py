"""Unit tests for SSRF-guarded HTTP security headers and TLS auditing."""

from __future__ import annotations

import httpx
import pytest

from app.schemas.url import TLSSummary
from app.services.headers import SSRFBlockedError, audit_security_headers, run_headers_audit


def test_audit_headers_perfect_grade_a() -> None:
    tls = TLSSummary(
        https=True,
        available=True,
        valid=True,
        protocol="TLSv1.3",
        issuer="CN=Let's Encrypt",
        days_until_expiry=75,
    )
    audit = audit_security_headers(
        final_url="https://secure.example.com/",
        status_code=200,
        headers={
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        },
        tls=tls,
    )
    assert audit.score == 100
    assert audit.grade == "A"
    assert audit.missing_or_weak == []
    assert audit.remediation == []


def test_audit_headers_missing_all_and_wildcard_cors_credentials_grade_f() -> None:
    tls = TLSSummary(https=True, available=True, valid=True, days_until_expiry=60)
    audit = audit_security_headers(
        final_url="https://insecure.example.com/",
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
        tls=tls,
    )
    assert audit.grade == "F"
    assert audit.score <= 20
    flagged_headers = {item.header for item in audit.missing_or_weak}
    assert "Strict-Transport-Security" in flagged_headers
    assert "Content-Security-Policy" in flagged_headers
    assert "X-Frame-Options" in flagged_headers
    assert "X-Content-Type-Options" in flagged_headers
    assert "Referrer-Policy" in flagged_headers
    assert "Permissions-Policy" in flagged_headers
    assert "Access-Control-Allow-Origin" in flagged_headers


def test_audit_headers_weak_csp_and_expired_tls_caps_at_f() -> None:
    tls = TLSSummary(
        https=True,
        available=True,
        valid=False,
        days_until_expiry=-3,
        error="Certificate expired",
    )
    audit = audit_security_headers(
        final_url="https://expired.example.com/",
        status_code=200,
        headers={
            "Strict-Transport-Security": "max-age=3600",
            "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "unsafe-url",
            "Permissions-Policy": "geolocation=()",
        },
        tls=tls,
    )
    assert audit.grade == "F"
    assert any(f.header == "Content-Security-Policy" and f.status == "weak" for f in audit.missing_or_weak)
    assert any(f.header == "Strict-Transport-Security" and f.status == "weak" for f in audit.missing_or_weak)
    assert any("TLS" in hint for hint in audit.remediation)


async def test_run_headers_audit_blocks_ssrf_before_outbound_request() -> None:
    called = False

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SSRFBlockedError) as exc_info:
            await run_headers_audit("http://169.254.169.254/latest/meta-data/", http_client=client)

    assert called is False
    assert "cloud_metadata_ip" in exc_info.value.blocked_reasons


async def test_run_headers_audit_blocks_redirect_to_internal_host() -> None:
    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host or "")
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:9000/secret"})

    async def dns_resolver(host: str) -> list[str]:
        return ["93.184.216.34"] if host == "public.example" else []

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SSRFBlockedError) as exc_info:
            await run_headers_audit(
                "https://public.example/",
                dns_resolver=dns_resolver,
                http_client=client,
            )

    assert seen_hosts == ["public.example"]
    assert "loopback_ipv4" in exc_info.value.blocked_reasons
