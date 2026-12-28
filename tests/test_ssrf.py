"""Unit tests for SSRF protection: schemes, IDNA, ports, IP pinning, CIDRs, redirects, deadlines."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.services.dns_client import dns_error
from app.services.ssrf import check_ssrf


@pytest.mark.parametrize(
    ("url", "expected_reason"),
    [
        ("file:///etc/passwd", "disallowed_scheme"),
        ("gopher://127.0.0.1:6379/_INFO", "disallowed_scheme"),
        ("ftp://example.com/file", "disallowed_scheme"),
        ("javascript:alert(1)", "disallowed_scheme"),
        ("http://127.0.0.1/admin", "loopback_ipv4"),
        ("http://10.0.0.5/internal", "private_rfc1918_10_8"),
        ("http://172.16.4.10/", "private_rfc1918_172_16_12"),
        ("http://192.168.1.1/", "private_rfc1918_192_168_16"),
        ("http://169.254.169.254/latest/meta-data/", "cloud_metadata_ip"),
        ("http://[::1]/", "loopback_ipv6"),
        ("http://[fc00::1]/", "private_unique_local_ipv6"),
        ("http://[fe80::1]/", "link_local_ipv6"),
        ("http://[fd00:ec2::254]/latest/meta-data/", "cloud_metadata_ip"),
        ("http://224.0.0.1/", "multicast_ipv4"),
        ("http://2130706433/", "ip_obfuscation_decimal"),
        ("http://0x7f000001/", "ip_obfuscation_hex"),
        ("http://0x7f.0.0.1/", "ip_obfuscation_hex"),
        ("http://0177.0.0.1/", "ip_obfuscation_octal"),
        ("http://017700000001/", "ip_obfuscation_octal"),
        ("http://127.1/", "ip_obfuscation_abbreviated_ipv4"),
        ("http://[::ffff:127.0.0.1]/", "ip_obfuscation_ipv6_mapped"),
        ("http://[::ffff:7f00:1]/", "ip_obfuscation_ipv6_mapped"),
        ("http://[::ffff:169.254.169.254]/", "ip_obfuscation_ipv6_mapped"),
        ("http://127\u30020\u30020\u30021/", "loopback_ipv4"),  # IDNA dot folding (C2)
        ("http://redis/", "single_label_hostname_not_allowed"),  # Single-label host (C2)
        ("http://localhost:8080/", "blocked_internal_hostname"),
        ("http://metadata.google.internal/computeMetadata/v1/", "cloud_metadata_ip"),
        ("https://example.com@127.0.0.1/", "embedded_credentials_not_allowed"),
        ("http://user:pass@example.com/", "embedded_credentials_not_allowed"),
        ("http://example.com\\@127.0.0.1/", "url_backslash_not_allowed"),
        ("https://example.com:25/", "disallowed_port"),  # Port allowlist (A8)
    ],
)
async def test_ssrf_blocks_dangerous_targets(url: str, expected_reason: str) -> None:
    async def public_dns(_: str) -> list[str]:
        return ["93.184.216.34"]

    res = await check_ssrf(url, dns_resolver=public_dns)
    assert res.data.safe is False
    assert expected_reason in res.data.blocked_reasons
    assert res.data.risk_score >= 80


async def test_ssrf_blocks_dns_rebinding_to_metadata_ip() -> None:
    async def malicious_dns(host: str) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"] if host == "rebind.evil.test" else []

    res = await check_ssrf("https://rebind.evil.test/hook", dns_resolver=malicious_dns)
    assert res.data.safe is False
    assert "cloud_metadata_ip" in res.data.blocked_reasons
    assert res.data.risk_score == 100


async def test_ssrf_allows_clean_public_https_url() -> None:
    async def public_dns(host: str) -> list[str]:
        assert host == "api.example.com"
        return ["93.184.216.34"]

    res = await check_ssrf("https://api.example.com/v1/ping", dns_resolver=public_dns)
    assert res.data.safe is True
    assert res.data.risk_score == 0
    assert res.data.resolved_ips == ["93.184.216.34"]
    assert res.warnings == []
    assert res.degraded is False


async def test_ssrf_pins_ip_sets_host_and_sni_and_falls_back_from_head_405() -> None:
    seen: list[tuple[str, str, str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.method,
                request.url.host,
                request.headers.get("host", ""),
                request.extensions.get("sni_hostname"),
            )
        )
        if request.method == "HEAD":
            return httpx.Response(405)
        return httpx.Response(200)

    async def public_dns(_: str) -> list[str]:
        return ["93.184.216.34"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await check_ssrf(
            "https://rebind.example/path",
            follow_redirects=True,
            dns_resolver=public_dns,
            http_client=client,
        )

    assert res.data.safe is True
    # Must connect directly to validated IP with original Host and SNI (C1) and fallback on 405 (A8)
    assert seen == [
        ("HEAD", "93.184.216.34", "rebind.example", "rebind.example"),
        ("GET", "93.184.216.34", "rebind.example", "rebind.example"),
    ]


@pytest.mark.parametrize("status_code", [302, 307, 308])
@pytest.mark.parametrize("location", ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"])
async def test_ssrf_blocks_unsafe_redirect_targets_before_fetching(status_code: int, location: str) -> None:
    requested_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_hosts.append(request.url.host)
        if request.url.host == "93.184.216.34":
            return httpx.Response(status_code, headers={"Location": location})
        raise AssertionError(f"Unsafe redirect target should never be requested: {request.url}")

    async def dns_resolver(host: str) -> list[str]:
        return ["93.184.216.34"] if host == "public.example" else []

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await check_ssrf(
            "https://public.example/start",
            follow_redirects=True,
            max_hops=3,
            dns_resolver=dns_resolver,
            http_client=client,
        )

    assert requested_hosts == ["93.184.216.34"]
    assert res.data.safe is False
    assert "redirect_target_blocked" in res.data.blocked_reasons
    assert len(res.data.redirect_chain) == 2
    assert res.data.redirect_chain[1].safe is False


async def test_ssrf_redirect_chain_respects_max_hops() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        step = int(request.url.path.strip("/") or "0")
        return httpx.Response(302, headers={"Location": f"https://public.example/{step + 1}"})

    async def dns_resolver(_: str) -> list[str]:
        return ["93.184.216.34"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await check_ssrf(
            "https://public.example/0",
            follow_redirects=True,
            max_hops=2,
            dns_resolver=dns_resolver,
            http_client=client,
        )

    assert res.data.safe is False
    assert "max_redirect_hops_exceeded" in res.data.blocked_reasons
    assert len(res.data.redirect_chain) == 3


async def test_ssrf_tarpit_hits_overall_deadline_and_dns_timeout_marks_degraded() -> None:
    async def slow_handler(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1.0)
        return httpx.Response(200)

    async def public_dns(_: str) -> list[str]:
        return ["93.184.216.34"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_handler)) as client:
        res = await check_ssrf(
            "https://tarpit.example/",
            follow_redirects=True,
            dns_resolver=public_dns,
            http_client=client,
            deadline_seconds=0.1,
        )
    assert res.degraded is True
    assert "deadline_exceeded" in res.data.blocked_reasons

    async def failing_dns(_: str):
        return dns_error("timeout")

    res2 = await check_ssrf("https://slowdns.example/", dns_resolver=failing_dns)
    assert res2.degraded is True
    assert "dns_lookup_error" in res2.data.blocked_reasons


async def test_ssrf_pinned_request_handles_idn_ipv6_and_disables_keepalive() -> None:
    from app.config import Settings
    from app.http_client import build_probe_client, build_rdap_client
    from app.services.ssrf import build_pinned_request_params

    # Probe client must disable keepalive to prevent shared-IP CDN SNI reuse
    cfg = Settings(app_env="local", allow_dev_bypass=True)
    probe = build_probe_client(cfg)
    rdap = build_rdap_client(cfg)
    try:
        assert probe._transport._pool._max_keepalive_connections == 0
        assert rdap._transport._pool._max_keepalive_connections == cfg.http_max_keepalive_connections
    finally:
        await probe.aclose()
        await rdap.aclose()

    # IDN URL + IPv6 validated IP must produce valid ASCII Host, Connection: close, and punycode SNI
    pinned_url, hdrs, ext = build_pinned_request_params(
        "https://münchen.de/test", "2606:2800:220:1:248:1893:25c8:1946"
    )
    req = httpx.Request("GET", pinned_url, headers=hdrs, extensions=ext)
    assert req.url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert req.headers["host"] == "xn--mnchen-3ya.de"
    assert req.headers["connection"] == "close"
    assert ext["sni_hostname"] == "xn--mnchen-3ya.de"

    seen_hosts: list[tuple[str, str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(
            (request.url.host, request.headers.get("host", ""), request.extensions.get("sni_hostname"))
        )
        return httpx.Response(200)

    async def idn_dns(host: str) -> list[str]:
        assert host == "xn--mnchen-3ya.de"
        return ["93.184.216.34"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await check_ssrf(
            "https://münchen.de/",
            follow_redirects=True,
            dns_resolver=idn_dns,
            http_client=client,
        )
    assert res.data.safe is True
    assert seen_hosts == [("93.184.216.34", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de")]

