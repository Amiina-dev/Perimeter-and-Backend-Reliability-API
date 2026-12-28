"""Unit tests for SSRF-guarded, IP-pinned HTTP security headers and TLS auditing."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.schemas.url import TLSSummary
from app.services.headers import (
    SSRFBlockedError,
    UpstreamFetchError,
    audit_security_headers,
    run_headers_audit,
)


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
    flagged = {item.header for item in audit.missing_or_weak}
    assert {
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Access-Control-Allow-Origin",
    }.issubset(flagged)


def test_audit_headers_handles_duplicate_csp_and_hsts_headers() -> None:
    tls = TLSSummary(https=True, available=True, valid=True, days_until_expiry=60)
    multi = httpx.Headers(
        [
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Strict-Transport-Security", "max-age=63072000"),
            ("Content-Security-Policy", "default-src 'self'; script-src 'self'"),
            ("Content-Security-Policy", "frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
        ]
    )
    audit = audit_security_headers(
        final_url="https://multi.example.com/",
        status_code=200,
        headers=multi,
        tls=tls,
    )
    # Second CSP satisfies frame-ancestors even without XFO; duplicate HSTS is flagged (R13)
    assert not any(f.header == "X-Frame-Options" for f in audit.missing_or_weak)
    assert not any(f.header == "Content-Security-Policy" for f in audit.missing_or_weak)
    assert any(
        f.header == "Strict-Transport-Security" and f.status == "misconfigured"
        for f in audit.missing_or_weak
    )


async def test_run_headers_audit_pins_ip_and_grades_expired_cert_as_f() -> None:
    pinned_calls: list[tuple[str, str, object]] = []
    insecure_used = False

    def verified_handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("Verified client must not be used after TLS verify failure")

    def insecure_handler(request: httpx.Request) -> httpx.Response:
        nonlocal insecure_used
        insecure_used = True
        pinned_calls.append(
            (request.url.host, request.headers.get("host", ""), request.extensions.get("sni_hostname"))
        )
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            },
        )

    async def dns_resolver(_: str) -> list[str]:
        return ["93.184.216.34"]

    async def tls_inspector(connect_ip: str, port: int, server_hostname: str) -> TLSSummary:
        assert connect_ip == "93.184.216.34"
        assert port == 443
        assert server_hostname == "expired.example.com"
        return TLSSummary(
            https=True,
            available=True,
            valid=False,
            issuer="CN=Expired CA",
            days_until_expiry=-10,
            error="TLS certificate verification failed: certificate has expired",
        )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(verified_handler)) as v_client,
        httpx.AsyncClient(transport=httpx.MockTransport(insecure_handler)) as i_client,
    ):
        res = await run_headers_audit(
            "https://expired.example.com/",
            dns_resolver=dns_resolver,
            http_client=v_client,
            insecure_http_client=i_client,
            tls_inspector=tls_inspector,
        )

    assert insecure_used is True
    assert pinned_calls == [("93.184.216.34", "expired.example.com", "expired.example.com")]
    # Expired cert returns complete audit capped at F instead of 502 (R12)
    assert res.data.grade == "F"
    assert res.data.tls.issuer == "CN=Expired CA"
    assert res.data.tls.days_until_expiry == -10


async def test_run_headers_audit_blocks_ssrf_and_redirect_and_deadline() -> None:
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

    def redirect_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/secret"})

    async def dns_resolver(host: str) -> list[str]:
        return ["93.184.216.34"] if host == "public.example" else []

    async def ok_tls(_ip: str, _port: int, _host: str) -> TLSSummary:
        return TLSSummary(https=True, available=True, valid=True, days_until_expiry=90)

    async with httpx.AsyncClient(transport=httpx.MockTransport(redirect_handler)) as client:
        with pytest.raises(SSRFBlockedError) as exc2:
            await run_headers_audit(
                "https://public.example/",
                dns_resolver=dns_resolver,
                http_client=client,
                tls_inspector=ok_tls,
            )
    assert "loopback_ipv4" in exc2.value.blocked_reasons

    async def slow_handler(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1.0)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_handler)) as client:
        with pytest.raises(UpstreamFetchError):
            await run_headers_audit(
                "https://public.example/",
                dns_resolver=dns_resolver,
                http_client=client,
                tls_inspector=ok_tls,
                deadline_seconds=0.1,
            )


async def test_run_headers_audit_uses_punycode_host_and_sni_for_idn_url() -> None:
    seen_sni: list[str] = []
    seen_host_header: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_host_header.append(request.headers.get("host", ""))
        assert request.headers.get("connection") == "close"
        assert request.extensions.get("sni_hostname") == "xn--mnchen-3ya.de"
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            },
        )

    async def idn_dns(host: str) -> list[str]:
        assert host == "xn--mnchen-3ya.de"
        return ["93.184.216.34"]

    async def tls_inspector(connect_ip: str, port: int, server_hostname: str) -> TLSSummary:
        assert connect_ip == "93.184.216.34"
        seen_sni.append(server_hostname)
        return TLSSummary(https=True, available=True, valid=True, days_until_expiry=90)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await run_headers_audit(
            "https://münchen.de/",
            dns_resolver=idn_dns,
            http_client=client,
            tls_inspector=tls_inspector,
        )

    assert res.data.grade == "A"
    assert seen_sni == ["xn--mnchen-3ya.de"]
    assert seen_host_header == ["xn--mnchen-3ya.de"]

