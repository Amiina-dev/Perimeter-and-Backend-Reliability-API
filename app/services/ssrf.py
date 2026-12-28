"""Deterministic SSRF defense service with IP pinning, IDNA re-checks, port policy, and deadlines.

Key security guarantees:
- Eliminates DNS-rebinding TOCTOU by connecting outbound HTTP requests directly to a
  DNS-validated IP with explicit ``Host`` header and TLS ``sni_hostname`` (C1).
- Re-runs obfuscation, IP-literal, and blocked-hostname checks AFTER IDNA/UTS-46 folding
  (catching ``127。0。0。1``) and rejects single-label hostnames like ``http://redis/`` (C2).
- Wraps outbound checks in an overall ``asyncio.timeout`` wall-clock deadline (C4).
- Uses ``trust_env=False`` on all HTTP clients (C5).
- Distinguishes DNS timeouts/errors (``degraded=True``) from NXDOMAIN/NoAnswer (C6).
- Restricts outbound ports to an explicit allowlist (default 80, 443, 8080, 8443) and uses
  ``HEAD`` with ``GET`` fallback on HTTP 405 when chasing redirects (A8).
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import AsyncIterator, Awaitable, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.schemas.url import RedirectHop, SSRFCheckData
from app.services.dns_client import (
    DNSClient,
    DNSClientProtocol,
    DNSResult,
    DNSStatus,
    build_default_resolver,
    dns_found,
    dns_nx,
)
from app.services.domain_utils import DEFAULT_PORTS, to_ascii_host
from app.services.result import ServiceResult

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolverFn = Callable[[str], Awaitable[list[str] | DNSResult]]

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
HARD_MAX_REDIRECT_HOPS = 5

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


@dataclass(frozen=True)
class URLValidationOutcome:
    safe: bool
    scheme: str
    ascii_host: str | None
    port: int | None
    resolved_ips: list[str] = field(default_factory=list)
    blocked_reasons: list[str] = field(default_factory=list)
    dns_error: bool = False


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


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

    if ":" in host:
        try:
            ip_obj = ipaddress.ip_address(host)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                reasons.append("ip_obfuscation_ipv6_mapped")
        except ValueError:
            reasons.append("malformed_ipv6_literal")
        return reasons

    if HEX_ONLY_RE.match(host):
        reasons.append("ip_obfuscation_hex")
        return reasons
    if OCTAL_ONLY_RE.match(host) and len(host) > 1:
        reasons.append("ip_obfuscation_octal")
        return reasons
    if DECIMAL_ONLY_RE.match(host):
        reasons.append("ip_obfuscation_decimal")
        return reasons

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


def _check_blocked_hostname(host: str) -> list[str]:
    reasons: list[str] = []
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        reasons.append("blocked_internal_hostname")
        if host in {"metadata.google.internal", "metadata.goog", "metadata", "instance-data"}:
            reasons.append("cloud_metadata_ip")
    return reasons


def _compute_risk_score(blocked_reasons: list[str], *, scheme: str) -> int:
    if not blocked_reasons:
        return 5 if scheme == "http" else 0

    weights = {
        "cloud_metadata_ip": 100,
        "blocked_internal_hostname": 95,
        "single_label_hostname_not_allowed": 90,
        "loopback_ipv4": 95,
        "loopback_ipv6": 95,
        "ip_obfuscation_ipv6_mapped": 95,
        "ip_obfuscation_decimal": 95,
        "ip_obfuscation_hex": 95,
        "ip_obfuscation_octal": 95,
        "ip_obfuscation_abbreviated_ipv4": 90,
        "disallowed_scheme": 95,
        "disallowed_port": 85,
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
        "dns_lookup_error": 70,
        "deadline_exceeded": 65,
    }
    return min(100, max(0, max((weights.get(r, 80) for r in blocked_reasons), default=80)))


async def _resolve_addresses(
    ascii_host: str,
    *,
    dns_client: DNSClientProtocol | None,
    dns_resolver: DNSResolverFn | None,
    dns_timeout_seconds: float,
) -> DNSResult:
    if dns_resolver is not None:
        raw = await dns_resolver(ascii_host)
        if isinstance(raw, DNSResult):
            return raw
        return dns_found(raw) if raw else dns_nx()
    if dns_client is not None:
        return await dns_client.a_aaaa(ascii_host)
    client = DNSClient(
        resolver=build_default_resolver(dns_timeout_seconds),
        timeout_seconds=dns_timeout_seconds,
    )
    return await client.a_aaaa(ascii_host)


async def validate_single_url(
    url: str,
    *,
    dns_client: DNSClientProtocol | None = None,
    dns_resolver: DNSResolverFn | None = None,
    dns_timeout_seconds: float = 2.5,
    allowed_ports: frozenset[int] | set[int] | list[int] | None = None,
) -> URLValidationOutcome:
    """Validate a single URL without making an HTTP request."""
    blocked_reasons: list[str] = []
    resolved_ips: list[str] = []
    port_allowlist = frozenset(allowed_ports) if allowed_ports is not None else DEFAULT_ALLOWED_PORTS

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return URLValidationOutcome(False, "", None, None, [], ["url_control_characters"])

    if "\\" in url:
        return URLValidationOutcome(False, "", None, None, [], ["url_backslash_not_allowed"])

    try:
        parsed = urlsplit(url)
    except ValueError:
        return URLValidationOutcome(False, "", None, None, [], ["malformed_url"])

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return URLValidationOutcome(False, scheme, None, None, [], ["disallowed_scheme"])

    if not parsed.netloc:
        return URLValidationOutcome(False, scheme, None, None, [], ["missing_hostname"])

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        blocked_reasons.append("embedded_credentials_not_allowed")

    try:
        explicit_port = parsed.port
        effective_port = explicit_port if explicit_port is not None else DEFAULT_PORTS[scheme]
        if not (1 <= effective_port <= 65535):
            blocked_reasons.append("invalid_port")
        elif effective_port not in port_allowlist:
            blocked_reasons.append("disallowed_port")
    except ValueError:
        effective_port = None
        blocked_reasons.append("invalid_port")

    raw_host = _extract_raw_host(parsed.netloc)
    if not raw_host:
        blocked_reasons.append("missing_hostname")
        return URLValidationOutcome(False, scheme, None, effective_port, [], _dedupe(blocked_reasons))

    # 1. Pre-IDNA obfuscation check
    obfuscation_reasons = detect_ip_obfuscation(raw_host)
    if obfuscation_reasons:
        blocked_reasons.extend(obfuscation_reasons)
        try:
            ip_obj = ipaddress.ip_address(raw_host)
            resolved_ips.append(str(ip_obj))
            blocked_reasons.extend(classify_ip(str(ip_obj)))
        except ValueError:
            pass
        return URLValidationOutcome(
            False, scheme, None, effective_port, _dedupe(resolved_ips), _dedupe(blocked_reasons)
        )

    normalized_host = raw_host.strip().lower().rstrip(".")

    # 2. Direct IP literal check (IPv4 or IPv6)
    try:
        direct_ip: IPAddress | None = ipaddress.ip_address(normalized_host)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        resolved_ips = [str(direct_ip)]
        blocked_reasons.extend(classify_ip(str(direct_ip)))
        blocked_reasons = _dedupe(blocked_reasons)
        return URLValidationOutcome(
            len(blocked_reasons) == 0, scheme, str(direct_ip), effective_port, resolved_ips, blocked_reasons
        )

    # 3. Pre-IDNA blocked hostname check
    host_blocks = _check_blocked_hostname(normalized_host)
    if host_blocks:
        blocked_reasons.extend(host_blocks)
        return URLValidationOutcome(False, scheme, None, effective_port, [], _dedupe(blocked_reasons))

    # 4. Fold IDNA (UTS-46) and cross-check against httpx.URL's parsed host (C2)
    try:
        ascii_host = to_ascii_host(normalized_host)
    except ValueError:
        blocked_reasons.append("invalid_hostname")
        return URLValidationOutcome(False, scheme, None, effective_port, [], _dedupe(blocked_reasons))

    try:
        httpx_host = httpx.URL(url).host.rstrip(".").lower()
    except (httpx.InvalidURL, ValueError):
        blocked_reasons.append("malformed_url")
        return URLValidationOutcome(False, scheme, None, effective_port, [], _dedupe(blocked_reasons))

    # 5. Re-run obfuscation, IP-literal, and blocked-hostname checks on BOTH folded hosts (C2)
    for candidate in _dedupe([h for h in (ascii_host, httpx_host) if h]):
        post_obf = detect_ip_obfuscation(candidate)
        if post_obf:
            blocked_reasons.extend(post_obf)
        try:
            folded_ip = ipaddress.ip_address(candidate)
            resolved_ips.append(str(folded_ip))
            blocked_reasons.extend(classify_ip(str(folded_ip)))
            return URLValidationOutcome(
                len(blocked_reasons) == 0,
                scheme,
                str(folded_ip),
                effective_port,
                _dedupe(resolved_ips),
                _dedupe(blocked_reasons),
            )
        except ValueError:
            pass
        blocked_reasons.extend(_check_blocked_hostname(candidate))
        if "." not in candidate:
            blocked_reasons.append("single_label_hostname_not_allowed")

    if blocked_reasons:
        return URLValidationOutcome(
            False, scheme, ascii_host, effective_port, _dedupe(resolved_ips), _dedupe(blocked_reasons)
        )

    # 6. Resolve DNS A & AAAA records (three-state)
    dns_res = await _resolve_addresses(
        ascii_host,
        dns_client=dns_client,
        dns_resolver=dns_resolver,
        dns_timeout_seconds=dns_timeout_seconds,
    )
    if dns_res.is_error:
        blocked_reasons.append("dns_lookup_error")
        return URLValidationOutcome(
            False, scheme, ascii_host, effective_port, [], _dedupe(blocked_reasons), dns_error=True
        )

    resolved_ips = _dedupe(list(dns_res.records))
    if not resolved_ips:
        blocked_reasons.append("dns_resolution_failed")
        return URLValidationOutcome(False, scheme, ascii_host, effective_port, [], _dedupe(blocked_reasons))

    for ip_str in resolved_ips:
        blocked_reasons.extend(classify_ip(ip_str))

    blocked_reasons = _dedupe(blocked_reasons)
    return URLValidationOutcome(
        len(blocked_reasons) == 0, scheme, ascii_host, effective_port, resolved_ips, blocked_reasons
    )


def build_pinned_request_params(url: str, validated_ip: str) -> tuple[str, dict[str, str], dict[str, object]]:
    """Construct IP-pinned URL, ASCII Host header, Connection: close, and TLS ``sni_hostname`` (C1)."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip().rstrip(".")
    original_host = raw_host
    if raw_host and ":" not in raw_host:
        try:
            ipaddress.ip_address(raw_host)
        except ValueError:
            original_host = to_ascii_host(raw_host)
    port = parsed.port or DEFAULT_PORTS[scheme]

    ip_literal = f"[{validated_ip}]" if ":" in validated_ip else validated_ip
    pinned_netloc = f"{ip_literal}:{port}"
    pinned_url = urlunsplit((scheme, pinned_netloc, parsed.path or "/", parsed.query, ""))

    host_is_default_port = port == DEFAULT_PORTS[scheme]
    orig_host_hdr = f"[{original_host}]" if ":" in original_host else original_host
    host_header = orig_host_hdr if host_is_default_port else f"{orig_host_hdr}:{port}"

    headers = {"Host": host_header, "Connection": "close"}
    extensions: dict[str, object] = {}
    if scheme == "https" and original_host:
        extensions["sni_hostname"] = original_host
    return pinned_url, headers, extensions


@asynccontextmanager
async def pinned_request(
    client: httpx.AsyncClient,
    url: str,
    validated_ip: str,
    *,
    method: str = "HEAD",
    fallback_get_on_405: bool = True,
) -> AsyncIterator[httpx.Response]:
    """Stream an HTTP request pinned to ``validated_ip`` with original Host and SNI (C1, A8)."""
    pinned_url, headers, extensions = build_pinned_request_params(url, validated_ip)
    async with client.stream(method, pinned_url, headers=headers, extensions=extensions) as resp:
        if method == "HEAD" and fallback_get_on_405 and resp.status_code == 405:
            pass
        else:
            yield resp
            return
    async with client.stream("GET", pinned_url, headers=headers, extensions=extensions) as get_resp:
        yield get_resp


async def check_ssrf(
    url: str,
    *,
    follow_redirects: bool = False,
    max_hops: int = 3,
    dns_client: DNSClientProtocol | None = None,
    dns_resolver: DNSResolverFn | None = None,
    http_client: httpx.AsyncClient | None = None,
    dns_timeout_seconds: float = 2.5,
    http_timeout_seconds: float = 5.0,
    deadline_seconds: float = 10.0,
    allowed_ports: frozenset[int] | set[int] | list[int] | None = None,
    user_agent: str = "PerimeterReliabilityAPI/1.1",
) -> ServiceResult[SSRFCheckData]:
    """Evaluate SSRF safety of a URL, optionally following redirects with IP pinning per hop."""
    warnings: list[str] = []
    redirect_chain: list[RedirectHop] = []
    all_resolved_ips: list[str] = []
    all_blocked_reasons: list[str] = []
    degraded = False

    current_url = url
    visited_urls: set[str] = set()
    first_scheme = ""
    hop_limit = min(max(0, max_hops), HARD_MAX_REDIRECT_HOPS) if follow_redirects else 0

    owns_client = http_client is None and follow_redirects
    client = (
        http_client
        if http_client is not None
        else (
            httpx.AsyncClient(
                trust_env=False,
                timeout=httpx.Timeout(connect=3.0, read=http_timeout_seconds, write=3.0, pool=2.0),
                limits=httpx.Limits(max_keepalive_connections=0),
                follow_redirects=False,
                headers={"User-Agent": user_agent},
            )
            if follow_redirects
            else None
        )
    )

    try:
        async with asyncio.timeout(deadline_seconds):
            for hop in range(hop_limit + 1):
                outcome = await validate_single_url(
                    current_url,
                    dns_client=dns_client,
                    dns_resolver=dns_resolver,
                    dns_timeout_seconds=dns_timeout_seconds,
                    allowed_ports=allowed_ports,
                )
                if hop == 0:
                    first_scheme = outcome.scheme

                all_resolved_ips.extend(outcome.resolved_ips)
                if outcome.dns_error:
                    degraded = True
                    warnings.append(f"DNS lookup timed out or failed transiently at hop {hop}.")

                if not outcome.safe:
                    if hop > 0:
                        all_blocked_reasons.append("redirect_target_blocked")
                    all_blocked_reasons.extend(outcome.blocked_reasons)
                    redirect_chain.append(
                        RedirectHop(
                            hop=hop,
                            url=current_url,
                            status_code=None,
                            location=None,
                            resolved_ips=outcome.resolved_ips,
                            safe=False,
                            blocked_reasons=outcome.blocked_reasons,
                        )
                    )
                    break

                if not follow_redirects:
                    break

                visited_urls.add(current_url)
                assert client is not None
                validated_ip = outcome.resolved_ips[0]
                try:
                    async with pinned_request(
                        client,
                        current_url,
                        validated_ip,
                        method="HEAD",
                        fallback_get_on_405=True,
                    ) as response:
                        status_code = response.status_code
                        location_header = response.headers.get("location")
                except (httpx.TimeoutException, httpx.HTTPError) as exc:
                    degraded = True
                    warnings.append(f"HTTP fetch failed at hop {hop}: {type(exc).__name__}")
                    redirect_chain.append(
                        RedirectHop(
                            hop=hop,
                            url=current_url,
                            status_code=None,
                            location=None,
                            resolved_ips=outcome.resolved_ips,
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
                            resolved_ips=outcome.resolved_ips,
                            safe=True,
                            blocked_reasons=[],
                        )
                    )
                    if next_url in visited_urls:
                        all_blocked_reasons.append("redirect_loop_detected")
                        break
                    if hop >= hop_limit:
                        all_blocked_reasons.append("max_redirect_hops_exceeded")
                        warnings.append(f"Redirect chain exceeded max_hops ({hop_limit}).")
                        break
                    current_url = next_url
                    continue

                redirect_chain.append(
                    RedirectHop(
                        hop=hop,
                        url=current_url,
                        status_code=status_code,
                        location=None,
                        resolved_ips=outcome.resolved_ips,
                        safe=True,
                        blocked_reasons=[],
                    )
                )
                break
    except TimeoutError:
        degraded = True
        all_blocked_reasons.append("deadline_exceeded")
        warnings.append(f"SSRF check exceeded wall-clock deadline of {deadline_seconds}s.")
    finally:
        if owns_client and client is not None:
            await client.aclose()

    deduped_ips = _dedupe(all_resolved_ips)
    deduped_reasons = _dedupe(all_blocked_reasons)
    is_safe = len(deduped_reasons) == 0
    risk_score = _compute_risk_score(deduped_reasons, scheme=first_scheme)

    return ServiceResult(
        data=SSRFCheckData(
            safe=is_safe,
            risk_score=risk_score,
            resolved_ips=deduped_ips,
            blocked_reasons=deduped_reasons,
            redirect_chain=redirect_chain,
        ),
        warnings=warnings,
        degraded=degraded,
    )
