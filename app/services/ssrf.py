"""Deterministic SSRF defense service with IP obfuscation, DNS, CIDR, and redirect-hop checks."""

from __future__ import annotations

import ipaddress
import re
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import httpx
import idna

from app.schemas.url import RedirectHop, SSRFCheckData

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolverFn = Callable[[str], Awaitable[list[str]]]

ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS/GCP/Azure/DO IMDS
        ipaddress.ip_address("169.254.170.2"),    # AWS ECS task metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.ip_address("fd00:ec2::254"),    # AWS IPv6 IMDS
    }
)

BLOCKED_IPV4_NETWORKS: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.IPv4Network("0.0.0.0/8"), "unspecified_ipv4_range"),
    (ipaddress.IPv4Network("10.0.0.0/8"), "private_rfc1918_10_8"),
    (ipaddress.IPv4Network("100.64.0.0/10"), "shared_cgnat_100_64_10"),
    (ipaddress.IPv4Network("127.0.0.0/8"), "loopback_ipv4"),
    (ipaddress.IPv4Network("169.254.0.0/16"), "link_local_ipv4"),
    (ipaddress.IPv4Network("172.16.0.0/12"), "private_rfc1918_172_16_12"),
    (ipaddress.IPv4Network("192.0.0.0/24"), "ietf_protocol_assignments"),
    (ipaddress.IPv4Network("192.0.2.0/24"), "documentation_test_net_1"),
    (ipaddress.IPv4Network("192.168.0.0/16"), "private_rfc1918_192_168_16"),
    (ipaddress.IPv4Network("198.18.0.0/15"), "benchmarking_network"),
    (ipaddress.IPv4Network("198.51.100.0/24"), "documentation_test_net_2"),
    (ipaddress.IPv4Network("203.0.113.0/24"), "documentation_test_net_3"),
    (ipaddress.IPv4Network("224.0.0.0/4"), "multicast_ipv4"),
    (ipaddress.IPv4Network("240.0.0.0/4"), "reserved_ipv4"),
)

BLOCKED_IPV6_NETWORKS: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.IPv6Network("::/128"), "unspecified_ipv6"),
    (ipaddress.IPv6Network("::1/128"), "loopback_ipv6"),
    (ipaddress.IPv6Network("::ffff:0:0/96"), "ipv4_mapped_ipv6"),
    (ipaddress.IPv6Network("64:ff9b::/96"), "nat64_ipv6"),
    (ipaddress.IPv6Network("64:ff9b:1::/48"), "nat64_local_ipv6"),
    (ipaddress.IPv6Network("100::/64"), "discard_ipv6"),
    (ipaddress.IPv6Network("2001:db8::/32"), "documentation_ipv6"),
    (ipaddress.IPv6Network("fc00::/7"), "private_unique_local_ipv6"),
    (ipaddress.IPv6Network("fe80::/10"), "link_local_ipv6"),
    (ipaddress.IPv6Network("ff00::/8"), "multicast_ipv6"),
)

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)

DECIMAL_ONLY_RE = re.compile(r"^\d+$")
HEX_ONLY_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
OCTAL_ONLY_RE = re.compile(r"^0[0-7]+$")
NUMERIC_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)$")


def _extract_raw_host(netloc: str) -> str:
    """Extract raw host portion from netloc without normalizing IP literals."""
    hostport = netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket != -1:
            return hostport[1:end_bracket]
        return hostport
    if hostport.count(":") == 1:
        return hostport.split(":", 1)[0]
    return hostport


def detect_ip_obfuscation(raw_host: str) -> list[str]:
    """Detect decimal, hex, octal, abbreviated IPv4, and IPv6-mapped IP obfuscation."""
    reasons: list[str] = []
    host = raw_host.strip().rstrip(".")
    if not host:
        return reasons

    if "%" in host:
        reasons.append("ipv6_zone_id_not_allowed")
        return reasons

    # Check IPv6 literal (including IPv6-mapped IPv4 such as ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if ":" in host:
        try:
            ip_obj = ipaddress.ip_address(host)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                reasons.append("ip_obfuscation_ipv6_mapped")
        except ValueError:
            reasons.append("malformed_ipv6_literal")
        return reasons

    # Single-token decimal / hex / octal integer IPs (e.g. 2130706433, 0x7f000001, 017700000001)
    if HEX_ONLY_RE.match(host):
        reasons.append("ip_obfuscation_hex")
        return reasons
    if OCTAL_ONLY_RE.match(host) and len(host) > 1:
        reasons.append("ip_obfuscation_octal")
        return reasons
    if DECIMAL_ONLY_RE.match(host):
        reasons.append("ip_obfuscation_decimal")
        return reasons

    # Dotted numeric forms: check for hex/octal octets or abbreviated 2-3 part IPv4 (e.g. 127.1)
    parts = host.split(".")
    if 2 <= len(parts) <= 4 and all(NUMERIC_PART_RE.match(p) for p in parts):
        has_hex = any(p.lower().startswith("0x") for p in parts)
        has_octal = any(len(p) > 1 and p.startswith("0") and not p.lower().startswith("0x") for p in parts)
        if has_hex:
            reasons.append("ip_obfuscation_hex")
        if has_octal:
            reasons.append("ip_obfuscation_octal")
        if len(parts) < 4:
            reasons.append("ip_obfuscation_abbreviated_ipv4")

    return reasons


def classify_ip(ip_str: str) -> list[str]:
    """Return all SSRF block reasons for a single IPv4 or IPv6 address."""
    reasons: list[str] = []
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return ["invalid_ip_address"]

    if ip in CLOUD_METADATA_IPS:
        reasons.append("cloud_metadata_ip")

    if isinstance(ip, ipaddress.IPv4Address):
        for network, reason in BLOCKED_IPV4_NETWORKS:
            if ip in network:
                reasons.append(reason)
        if not reasons and not ip.is_global:
            reasons.append("non_global_ipv4")
    else:
        for network, reason in BLOCKED_IPV6_NETWORKS:
            if ip in network:
                reasons.append(reason)

        # Unwrap embedded IPv4 addresses (IPv4-mapped, 6to4, Teredo)
        embedded_v4: list[ipaddress.IPv4Address] = []
        if ip.ipv4_mapped is not None:
            embedded_v4.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            embedded_v4.append(ip.sixtofour)
        if ip.teredo is not None:
            embedded_v4.extend(ip.teredo)

        for v4 in embedded_v4:
            for sub_reason in classify_ip(str(v4)):
                if sub_reason not in reasons:
                    reasons.append(sub_reason)

        if not reasons and not ip.is_global:
            reasons.append("non_global_ipv6")

    return _dedupe(reasons)


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


async def default_dns_resolver(hostname: str, timeout_seconds: float = 3.0) -> list[str]:
    """Resolve both A and AAAA DNS records asynchronously with strict timeout."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds

    ips: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answers = await resolver.resolve(hostname, rdtype, lifetime=timeout_seconds)
            for rdata in answers:
                ips.append(rdata.to_text())
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            continue
    return _dedupe(ips)


def _compute_risk_score(blocked_reasons: list[str], *, scheme: str) -> int:
    if not blocked_reasons:
        return 5 if scheme == "http" else 0

    weights = {
        "cloud_metadata_ip": 100,
        "blocked_internal_hostname": 95,
        "loopback_ipv4": 95,
        "loopback_ipv6": 95,
        "ip_obfuscation_ipv6_mapped": 95,
        "ip_obfuscation_decimal": 95,
        "ip_obfuscation_hex": 95,
        "ip_obfuscation_octal": 95,
        "ip_obfuscation_abbreviated_ipv4": 90,
        "disallowed_scheme": 95,
        "url_control_characters": 95,
        "url_backslash_not_allowed": 95,
        "embedded_credentials_not_allowed": 85,
        "link_local_ipv4": 90,
        "link_local_ipv6": 90,
        "private_rfc1918_10_8": 90,
        "private_rfc1918_172_16_12": 90,
        "private_rfc1918_192_168_16": 90,
        "private_unique_local_ipv6": 90,
        "shared_cgnat_100_64_10": 85,
        "ipv4_mapped_ipv6": 90,
        "redirect_target_blocked": 95,
        "redirect_loop_detected": 75,
        "max_redirect_hops_exceeded": 65,
        "dns_resolution_failed": 70,
    }
    score = max((weights.get(r, 80) for r in blocked_reasons), default=80)
    return min(100, max(0, score))


async def validate_single_url(
    url: str,
    *,
    dns_resolver: DNSResolverFn | None = None,
    dns_timeout_seconds: float = 3.0,
) -> tuple[bool, str, list[str], list[str]]:
    """Validate a single URL without making an HTTP request.

    Returns: (safe, scheme, resolved_ips, blocked_reasons)
    """
    blocked_reasons: list[str] = []
    resolved_ips: list[str] = []

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        blocked_reasons.append("url_control_characters")
        return False, "", [], blocked_reasons

    if "\\" in url:
        blocked_reasons.append("url_backslash_not_allowed")
        return False, "", [], blocked_reasons

    try:
        parsed = urlsplit(url)
    except ValueError:
        blocked_reasons.append("malformed_url")
        return False, "", [], blocked_reasons

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        blocked_reasons.append("disallowed_scheme")
        return False, scheme, [], blocked_reasons

    if not parsed.netloc:
        blocked_reasons.append("missing_hostname")
        return False, scheme, [], blocked_reasons

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        blocked_reasons.append("embedded_credentials_not_allowed")

    # Validate explicit port if present
    try:
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            blocked_reasons.append("invalid_port")
    except ValueError:
        blocked_reasons.append("invalid_port")

    raw_host = _extract_raw_host(parsed.netloc)
    if not raw_host:
        blocked_reasons.append("missing_hostname")
        return False, scheme, [], _dedupe(blocked_reasons)

    # Check IP obfuscation before any normalization
    obfuscation_reasons = detect_ip_obfuscation(raw_host)
    if obfuscation_reasons:
        blocked_reasons.extend(obfuscation_reasons)
        # If it is a valid IPv6-mapped literal, also classify the underlying IP for clearer diagnostics
        try:
            ip_obj = ipaddress.ip_address(raw_host)
            resolved_ips.append(str(ip_obj))
            blocked_reasons.extend(classify_ip(str(ip_obj)))
        except ValueError:
            pass
        return False, scheme, _dedupe(resolved_ips), _dedupe(blocked_reasons)

    normalized_host = raw_host.strip().lower().rstrip(".")

    # Check direct IP literal (IPv4 or IPv6)
    direct_ip: IPAddress | None = None
    try:
        direct_ip = ipaddress.ip_address(normalized_host)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        resolved_ips = [str(direct_ip)]
        blocked_reasons.extend(classify_ip(str(direct_ip)))
        blocked_reasons = _dedupe(blocked_reasons)
        return len(blocked_reasons) == 0, scheme, resolved_ips, blocked_reasons

    # Check known internal/metadata hostnames
    if normalized_host in BLOCKED_HOSTNAMES or normalized_host.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        blocked_reasons.append("blocked_internal_hostname")
        if normalized_host in {"metadata.google.internal", "metadata.goog", "metadata", "instance-data"}:
            blocked_reasons.append("cloud_metadata_ip")
        return False, scheme, [], _dedupe(blocked_reasons)

    # Convert Unicode IDN hostnames to ASCII punycode
    try:
        ascii_host = idna.encode(normalized_host).decode("ascii")
    except idna.IDNAError:
        blocked_reasons.append("invalid_hostname")
        return False, scheme, [], _dedupe(blocked_reasons)

    # Resolve A and AAAA records
    resolver_fn = dns_resolver or (lambda host: default_dns_resolver(host, timeout_seconds=dns_timeout_seconds))
    ips = await resolver_fn(ascii_host)
    resolved_ips = _dedupe(ips)

    if not resolved_ips:
        blocked_reasons.append("dns_resolution_failed")
        return False, scheme, [], _dedupe(blocked_reasons)

    for ip_str in resolved_ips:
        blocked_reasons.extend(classify_ip(ip_str))

    blocked_reasons = _dedupe(blocked_reasons)
    return len(blocked_reasons) == 0, scheme, resolved_ips, blocked_reasons


async def check_ssrf(
    url: str,
    *,
    follow_redirects: bool = False,
    max_hops: int = 3,
    dns_resolver: DNSResolverFn | None = None,
    http_client: httpx.AsyncClient | None = None,
    dns_timeout_seconds: float = 3.0,
    http_timeout_seconds: float = 6.0,
    user_agent: str = "PerimeterReliabilityAPI/1.0",
) -> tuple[SSRFCheckData, list[str]]:
    """Evaluate SSRF safety of a URL, optionally validating every redirect hop before requesting."""
    warnings: list[str] = []
    redirect_chain: list[RedirectHop] = []
    all_resolved_ips: list[str] = []
    all_blocked_reasons: list[str] = []

    current_url = url
    visited_urls: set[str] = set()
    first_scheme = ""

    owns_client = http_client is None and follow_redirects
    client = (
        http_client
        if http_client is not None
        else (
            httpx.AsyncClient(
                timeout=httpx.Timeout(http_timeout_seconds),
                follow_redirects=False,
                headers={"User-Agent": user_agent},
            )
            if follow_redirects
            else None
        )
    )

    try:
        hop_limit = max_hops if follow_redirects else 0
        for hop in range(hop_limit + 1):
            safe, scheme, resolved_ips, blocked_reasons = await validate_single_url(
                current_url,
                dns_resolver=dns_resolver,
                dns_timeout_seconds=dns_timeout_seconds,
            )
            if hop == 0:
                first_scheme = scheme

            all_resolved_ips.extend(resolved_ips)

            if not safe:
                if hop > 0:
                    all_blocked_reasons.append("redirect_target_blocked")
                all_blocked_reasons.extend(blocked_reasons)
                redirect_chain.append(
                    RedirectHop(
                        hop=hop,
                        url=current_url,
                        status_code=None,
                        location=None,
                        resolved_ips=resolved_ips,
                        safe=False,
                        blocked_reasons=blocked_reasons,
                    )
                )
                break

            if not follow_redirects:
                break

            visited_urls.add(current_url)
            assert client is not None
            try:
                async with client.stream("GET", current_url) as response:
                    status_code = response.status_code
                    location_header = response.headers.get("location")
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                warnings.append(f"HTTP fetch failed at hop {hop}: {type(exc).__name__}")
                redirect_chain.append(
                    RedirectHop(
                        hop=hop,
                        url=current_url,
                        status_code=None,
                        location=None,
                        resolved_ips=resolved_ips,
                        safe=True,
                        blocked_reasons=[],
                    )
                )
                break

            if status_code in REDIRECT_STATUS_CODES and location_header:
                next_url = urljoin(current_url, location_header.strip())
                redirect_chain.append(
                    RedirectHop(
                        hop=hop,
                        url=current_url,
                        status_code=status_code,
                        location=next_url,
                        resolved_ips=resolved_ips,
                        safe=True,
                        blocked_reasons=[],
                    )
                )
                if next_url in visited_urls:
                    all_blocked_reasons.append("redirect_loop_detected")
                    break
                if hop >= max_hops:
                    all_blocked_reasons.append("max_redirect_hops_exceeded")
                    warnings.append(f"Redirect chain exceeded max_hops ({max_hops}).")
                    break
                current_url = next_url
                continue

            redirect_chain.append(
                RedirectHop(
                    hop=hop,
                    url=current_url,
                    status_code=status_code,
                    location=None,
                    resolved_ips=resolved_ips,
                    safe=True,
                    blocked_reasons=[],
                )
            )
            break
    finally:
        if owns_client and client is not None:
            await client.aclose()

    deduped_ips = _dedupe(all_resolved_ips)
    deduped_reasons = _dedupe(all_blocked_reasons)
    is_safe = len(deduped_reasons) == 0
    risk_score = _compute_risk_score(deduped_reasons, scheme=first_scheme)

    return (
        SSRFCheckData(
            safe=is_safe,
            risk_score=risk_score,
            resolved_ips=deduped_ips,
            blocked_reasons=deduped_reasons,
            redirect_chain=redirect_chain,
        ),
        warnings,
    )
