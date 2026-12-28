"""Unit tests for SSRF protection: schemes, IP obfuscation, CIDRs, metadata, and redirect hops."""

from __future__ import annotations

import httpx
import pytest

from app.services.ssrf import check_ssrf


@pytest.mark.parametrize(
    ("url", "expected_reason"),
    [
        ("file:///etc/passwd", "disallowed_scheme"),
        ("gopher://127.0.0.1:6379/_INFO", "disallowed_scheme"),
        ("ftp://example.com/file", "disallowed_scheme"),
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
        ("http://[::ffff:169.254.169.254]/", "ip_obfuscation_ipv6_mapped"),
        ("http://localhost:8080/", "blocked_internal_hostname"),
        ("http://metadata.google.internal/computeMetadata/v1/", "cloud_metadata_ip"),
        ("http://user:pass@example.com/", "embedded_credentials_not_allowed"),
        ("http://example.com\\@127.0.0.1/", "url_backslash_not_allowed"),
    ],
)
async def test_ssrf_blocks_dangerous_targets(url: str, expected_reason: str) -> None:
    async def public_dns(_: str) -> list[str]:
        return ["93.184.216.34"]

    result, _ = await check_ssrf(url, dns_resolver=public_dns)
    assert result.safe is False
    assert expected_reason in result.blocked_reasons
    assert result.risk_score >= 80


async def test_ssrf_blocks_dns_rebinding_to_private_or_metadata_ip() -> None:
    async def malicious_dns(host: str) -> list[str]:
        if host == "rebind.evil.test":
            return ["93.184.216.34", "169.254.169.254"]
        return []

    result, _ = await check_ssrf("https://rebind.evil.test/hook", dns_resolver=malicious_dns)
    assert result.safe is False
    assert "cloud_metadata_ip" in result.blocked_reasons
    assert "169.254.169.254" in result.resolved_ips
    assert result.risk_score == 100


async def test_ssrf_allows_clean_public_https_url() -> None:
    async def public_dns(host: str) -> list[str]:
        assert host == "api.example.com"
        return ["93.184.216.34"]

    result, warnings = await check_ssrf("https://api.example.com/v1/ping", dns_resolver=public_dns)
    assert result.safe is True
    assert result.risk_score == 0
    assert result.resolved_ips == ["93.184.216.34"]
    assert result.blocked_reasons == []
    assert warnings == []


async def test_ssrf_redirect_to_metadata_is_blocked_before_fetching() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.host == "public.example":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/iam/"},
            )
        raise AssertionError(f"Unsafe redirect target should never be requested: {request.url}")

    async def dns_resolver(host: str) -> list[str]:
        if host == "public.example":
            return ["93.184.216.34"]
        return []

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result, _ = await check_ssrf(
            "https://public.example/start",
            follow_redirects=True,
            max_hops=3,
            dns_resolver=dns_resolver,
            http_client=client,
        )

    assert requested_urls == ["https://public.example/start"]
    assert result.safe is False
    assert "redirect_target_blocked" in result.blocked_reasons
    assert "cloud_metadata_ip" in result.blocked_reasons
    assert len(result.redirect_chain) == 2
    assert result.redirect_chain[0].safe is True
    assert result.redirect_chain[1].safe is False


async def test_ssrf_redirect_chain_respects_max_hops() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        step = int(request.url.path.strip("/") or "0")
        return httpx.Response(302, headers={"Location": f"https://public.example/{step + 1}"})

    async def dns_resolver(_: str) -> list[str]:
        return ["93.184.216.34"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result, warnings = await check_ssrf(
            "https://public.example/0",
            follow_redirects=True,
            max_hops=2,
            dns_resolver=dns_resolver,
            http_client=client,
        )

    assert result.safe is False
    assert "max_redirect_hops_exceeded" in result.blocked_reasons
    assert len(result.redirect_chain) == 3
    assert warnings
