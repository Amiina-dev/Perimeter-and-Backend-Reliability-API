"""SSRF-safe, IP-pinned HTTP security headers and TLS metadata audit service.

- Connects to the DNS-validated IP for BOTH HTTP header fetches and TLS handshakes (C1).
- Enforces an overall ``asyncio.timeout`` wall-clock deadline (C4).
- Audits repeated response headers (e.g. multiple CSPs, duplicate HSTS) via ``get_list`` (R13).
- When TLS verification fails (expired / self-signed cert), falls back to an IP-pinned
  ``verify=False`` fetch (body never read) and a ``CERT_NONE`` handshake to extract issuer &
  expiry, returning a complete audit capped at grade ``F`` instead of a 502 (R12).
"""

from __future__ import annotations

import asyncio
import re
import ssl
from datetime import datetime, timezone
from typing import Awaitable, Callable, Mapping, Sequence
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509

from app.http_client import get_insecure_ssl_context, get_verified_ssl_context
from app.schemas.url import HeaderFinding, HeadersAuditData, TLSSummary
from app.services.dns_client import DNSClientProtocol
from app.services.result import ServiceResult
from app.services.ssrf import (
    DNSResolverFn,
    REDIRECT_STATUS_CODES,
    pinned_request,
    validate_single_url,
)

# Signature: (connect_ip, port, server_hostname) -> TLSSummary
TLSInspectorFn = Callable[[str, int, str], Awaitable[TLSSummary]]

HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
STRONG_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)
WEAK_REFERRER_POLICIES = frozenset(
    {
        "unsafe-url",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
    }
)


class SSRFBlockedError(Exception):
    """Raised when a target URL or redirect hop fails SSRF pre-checks."""

    def __init__(self, url: str, blocked_reasons: list[str], resolved_ips: list[str]) -> None:
        super().__init__(f"Target URL blocked by SSRF policy: {', '.join(blocked_reasons)}")
        self.url = url
        self.blocked_reasons = blocked_reasons
        self.resolved_ips = resolved_ips


class UpstreamFetchError(Exception):
    """Raised when the remote public server cannot be reached or exceeds the deadline."""


def _grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _parse_csp_directives(csp_value: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for raw_part in csp_value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split(None, 1)
        name = tokens[0].lower()
        val = tokens[1].strip() if len(tokens) > 1 else ""
        if name not in directives:
            directives[name] = val
    return directives


def _extract_cert_fields(
    der_cert: bytes, *, reference_now: datetime
) -> tuple[str, str, str, int]:
    cert = x509.load_der_x509_certificate(der_cert)
    not_after = cert.not_valid_after_utc
    days_until_expiry = (not_after - reference_now).days
    return (
        cert.issuer.rfc4514_string(),
        cert.subject.rfc4514_string(),
        not_after.isoformat(),
        days_until_expiry,
    )


async def _handshake_for_cert(
    connect_ip: str,
    port: int,
    server_hostname: str,
    *,
    ssl_ctx: ssl.SSLContext,
    timeout_seconds: float,
) -> tuple[str | None, bytes | None]:
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_ip, port, ssl=ssl_ctx, server_hostname=server_hostname),
            timeout=timeout_seconds,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        protocol = ssl_obj.version() if ssl_obj else None
        der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        return protocol, der_cert
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:  # noqa: BLE001
                pass


async def inspect_tls_metadata(
    connect_ip: str,
    port: int,
    server_hostname: str,
    *,
    timeout_seconds: float = 4.0,
    now: datetime | None = None,
) -> TLSSummary:
    """Perform an IP-pinned TLS handshake with SNI and parse peer certificate expiry/issuer."""
    reference_now = now or datetime.now(timezone.utc)

    try:
        protocol, der_cert = await _handshake_for_cert(
            connect_ip,
            port,
            server_hostname,
            ssl_ctx=get_verified_ssl_context(),
            timeout_seconds=timeout_seconds,
        )
        if not der_cert:
            return TLSSummary(
                https=True,
                available=False,
                valid=True,
                protocol=protocol,
                error="Peer certificate unavailable.",
            )

        issuer, subject, expires_at, days_until_expiry = _extract_cert_fields(
            der_cert, reference_now=reference_now
        )
        return TLSSummary(
            https=True,
            available=True,
            valid=days_until_expiry >= 0,
            protocol=protocol,
            issuer=issuer,
            subject=subject,
            expires_at=expires_at,
            days_until_expiry=days_until_expiry,
        )
    except ssl.SSLCertVerificationError as exc:
        verify_msg = f"TLS certificate verification failed: {exc.verify_message}"
        # Secondary CERT_NONE handshake to extract issuer & expiry for the report (R12)
        try:
            protocol, der_cert = await _handshake_for_cert(
                connect_ip,
                port,
                server_hostname,
                ssl_ctx=get_insecure_ssl_context(),
                timeout_seconds=timeout_seconds,
            )
            if der_cert:
                issuer, subject, expires_at, days_until_expiry = _extract_cert_fields(
                    der_cert, reference_now=reference_now
                )
                return TLSSummary(
                    https=True,
                    available=True,
                    valid=False,
                    protocol=protocol,
                    issuer=issuer,
                    subject=subject,
                    expires_at=expires_at,
                    days_until_expiry=days_until_expiry,
                    error=verify_msg,
                )
        except Exception:  # noqa: BLE001
            pass
        return TLSSummary(https=True, available=True, valid=False, error=verify_msg)
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        return TLSSummary(
            https=True,
            available=False,
            valid=None,
            error=f"TLS inspection unavailable: {type(exc).__name__}",
        )


def _normalize_header_lists(
    headers: Mapping[str, str] | httpx.Headers | Sequence[tuple[str, str]],
) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    if isinstance(headers, httpx.Headers):
        items = headers.multi_items()
    elif isinstance(headers, Mapping):
        items = list(headers.items())
    else:
        items = list(headers)

    for key, val in items:
        k = key.lower()
        v = val.strip()
        grouped.setdefault(k, []).append(v)
    return grouped


def audit_security_headers(
    *,
    final_url: str,
    status_code: int,
    headers: Mapping[str, str] | httpx.Headers | Sequence[tuple[str, str]],
    tls: TLSSummary,
) -> HeadersAuditData:
    """Deterministically score HTTP security headers and TLS posture (0-100, A-F)."""
    header_lists = _normalize_header_lists(headers)
    is_https = urlsplit(final_url).scheme.lower() == "https"

    score = 100
    findings: list[HeaderFinding] = []
    remediation: list[str] = []
    present: dict[str, str] = {}

    audited_keys = (
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
    )
    for key in audited_keys:
        vals = header_lists.get(key)
        if vals:
            present[key] = vals[0] if len(vals) == 1 else " | ".join(vals)

    # 1. Strict-Transport-Security (20 pts; inspect repeated headers via get_list)
    hsts_values = header_lists.get("strict-transport-security", [])
    if not is_https:
        score -= 20
        findings.append(
            HeaderFinding(
                header="Strict-Transport-Security",
                status="missing",
                severity="high",
                issue="Site served over plaintext HTTP; HSTS requires HTTPS.",
            )
        )
        remediation.append(
            "Serve traffic over HTTPS and add Strict-Transport-Security: max-age=31536000; includeSubDomains."
        )
    elif not hsts_values:
        score -= 20
        findings.append(
            HeaderFinding(
                header="Strict-Transport-Security",
                status="missing",
                severity="high",
                issue="Missing Strict-Transport-Security header on HTTPS response.",
            )
        )
        remediation.append(
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload."
        )
    else:
        if len(hsts_values) > 1:
            score -= 5
            findings.append(
                HeaderFinding(
                    header="Strict-Transport-Security",
                    status="misconfigured",
                    severity="low",
                    current_value=" | ".join(hsts_values)[:256],
                    issue="Multiple Strict-Transport-Security headers sent (RFC 6797: browsers only honor the first).",
                )
            )
            remediation.append("Emit a single consolidated Strict-Transport-Security header.")

        first_hsts = hsts_values[0]
        match = HSTS_MAX_AGE_RE.search(first_hsts)
        max_age = int(match.group(1)) if match else 0
        if max_age < 31_536_000:
            score -= 10
            findings.append(
                HeaderFinding(
                    header="Strict-Transport-Security",
                    status="weak",
                    severity="medium",
                    current_value=first_hsts,
                    issue=f"HSTS max-age ({max_age}s) is below recommended 31536000s (1 year).",
                )
            )
            remediation.append("Increase HSTS max-age to at least 31536000 seconds (1 year).")

    # 2. Content-Security-Policy (25 pts; browsers enforce each CSP header independently)
    csp_values = [v for v in header_lists.get("content-security-policy", []) if v]
    parsed_csps = [_parse_csp_directives(v) for v in csp_values]
    if not csp_values:
        score -= 25
        findings.append(
            HeaderFinding(
                header="Content-Security-Policy",
                status="missing",
                severity="high",
                issue="Missing Content-Security-Policy header.",
            )
        )
        remediation.append(
            "Define a restrictive Content-Security-Policy (e.g., default-src 'self'; object-src 'none'; frame-ancestors 'none')."
        )
    else:
        # Each CSP header is enforced concurrently; a site is strong if at least one policy restricts scripts
        # cleanly without unsafe-inline/unsafe-eval/wildcard, OR report per-policy weaknesses if none does.
        weak_policies: list[tuple[str, list[str]]] = []
        has_strong_script_policy = False
        for raw_csp, directives in zip(csp_values, parsed_csps):
            issues: list[str] = []
            script_src = directives.get("script-src", "")
            default_src = directives.get("default-src", "")
            effective_script = (script_src or default_src).lower()
            if not effective_script:
                issues.append("missing default-src/script-src fallback")
            else:
                if "'unsafe-inline'" in effective_script:
                    issues.append("allows 'unsafe-inline'")
                if "'unsafe-eval'" in effective_script:
                    issues.append("allows 'unsafe-eval'")
                if re.search(r"(?:^|\s)\*(?:\s|$)", effective_script):
                    issues.append("contains wildcard '*' source")
            if issues:
                weak_policies.append((raw_csp, issues))
            else:
                has_strong_script_policy = True

        if not has_strong_script_policy and weak_policies:
            score -= 12
            combined_issues = sorted({issue for _, iss in weak_policies for issue in iss})
            findings.append(
                HeaderFinding(
                    header="Content-Security-Policy",
                    status="weak",
                    severity="medium",
                    current_value=weak_policies[0][0][:256],
                    issue=f"Weak Content-Security-Policy: {', '.join(combined_issues)}.",
                )
            )
            remediation.append(
                "Harden Content-Security-Policy by removing 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources."
            )

    # 3. X-Frame-Options (15 pts; satisfied by CSP frame-ancestors in any CSP header)
    xfo_values = header_lists.get("x-frame-options", [])
    xfo = xfo_values[0] if xfo_values else None
    has_frame_ancestors = any(
        "frame-ancestors" in d and "*" not in d["frame-ancestors"] for d in parsed_csps
    )
    if not xfo and not has_frame_ancestors:
        score -= 15
        findings.append(
            HeaderFinding(
                header="X-Frame-Options",
                status="missing",
                severity="medium",
                issue="Missing X-Frame-Options (and no restrictive CSP frame-ancestors directive).",
            )
        )
        remediation.append("Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.")
    elif xfo and xfo.upper() not in {"DENY", "SAMEORIGIN"}:
        score -= 8
        findings.append(
            HeaderFinding(
                header="X-Frame-Options",
                status="weak",
                severity="medium",
                current_value=xfo,
                issue=f"Deprecated or invalid X-Frame-Options value '{xfo}'.",
            )
        )
        remediation.append("Use X-Frame-Options: DENY or SAMEORIGIN.")

    # 4. X-Content-Type-Options (15 pts)
    xcto_values = header_lists.get("x-content-type-options", [])
    xcto = xcto_values[0] if xcto_values else None
    if not xcto:
        score -= 15
        findings.append(
            HeaderFinding(
                header="X-Content-Type-Options",
                status="missing",
                severity="medium",
                issue="Missing X-Content-Type-Options header.",
            )
        )
        remediation.append("Add X-Content-Type-Options: nosniff.")
    elif xcto.lower() != "nosniff":
        score -= 10
        findings.append(
            HeaderFinding(
                header="X-Content-Type-Options",
                status="misconfigured",
                severity="medium",
                current_value=xcto,
                issue=f"Unexpected X-Content-Type-Options value '{xcto}'; expected 'nosniff'.",
            )
        )
        remediation.append("Set X-Content-Type-Options strictly to 'nosniff'.")

    # 5. Referrer-Policy (10 pts)
    ref_values = header_lists.get("referrer-policy", [])
    ref_policy = ", ".join(ref_values) if ref_values else None
    if not ref_policy:
        score -= 10
        findings.append(
            HeaderFinding(
                header="Referrer-Policy",
                status="missing",
                severity="low",
                issue="Missing Referrer-Policy header.",
            )
        )
        remediation.append("Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).")
    else:
        tokens = [t.strip().lower() for t in ref_policy.split(",") if t.strip()]
        effective = tokens[-1] if tokens else ""
        if effective in WEAK_REFERRER_POLICIES or effective not in STRONG_REFERRER_POLICIES:
            score -= 5
            findings.append(
                HeaderFinding(
                    header="Referrer-Policy",
                    status="weak",
                    severity="low",
                    current_value=ref_policy,
                    issue=f"Weak Referrer-Policy '{ref_policy}' may leak URL paths cross-origin.",
                )
            )
            remediation.append("Tighten Referrer-Policy to strict-origin-when-cross-origin or no-referrer.")

    # 6. Permissions-Policy (10 pts)
    if not header_lists.get("permissions-policy"):
        score -= 10
        findings.append(
            HeaderFinding(
                header="Permissions-Policy",
                status="missing",
                severity="low",
                issue="Missing Permissions-Policy header.",
            )
        )
        remediation.append(
            "Add Permissions-Policy restricting unused browser features (camera=(), microphone=(), geolocation=())."
        )

    # 7. Wildcard CORS check
    acao_values = header_lists.get("access-control-allow-origin", [])
    acac_values = header_lists.get("access-control-allow-credentials", [])
    acao = acao_values[0] if acao_values else None
    acac = acac_values[0].lower() if acac_values else ""
    if acao == "*":
        if acac == "true":
            score -= 20
            findings.append(
                HeaderFinding(
                    header="Access-Control-Allow-Origin",
                    status="misconfigured",
                    severity="high",
                    current_value="* (with Access-Control-Allow-Credentials: true)",
                    issue="Wildcard CORS combined with Access-Control-Allow-Credentials: true is insecure.",
                )
            )
            remediation.append("Replace wildcard Access-Control-Allow-Origin with an explicit origin allowlist.")
        else:
            score -= 10
            findings.append(
                HeaderFinding(
                    header="Access-Control-Allow-Origin",
                    status="weak",
                    severity="medium",
                    current_value="*",
                    issue="Wildcard CORS ('*') permits any cross-origin site to read responses.",
                )
            )
            remediation.append("Restrict Access-Control-Allow-Origin to trusted origins if responses are non-public.")

    # 8. TLS validity & expiry penalties
    grade_cap: str | None = None
    if not is_https:
        score -= 5
        grade_cap = "C"
    elif tls.valid is False:
        score -= 25
        grade_cap = "F"
        remediation.append("Renew or repair the invalid/untrusted TLS certificate immediately.")
    elif tls.days_until_expiry is not None:
        if tls.days_until_expiry < 0:
            score -= 25
            grade_cap = "F"
            remediation.append("TLS certificate is expired; renew immediately.")
        elif tls.days_until_expiry <= 14:
            score -= 10
            remediation.append(
                f"TLS certificate expires in {tls.days_until_expiry} days; rotate certificate soon."
            )

    score = max(0, min(100, score))
    grade = _grade_from_score(score)
    if grade_cap is not None:
        order = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}
        if order[grade] > order[grade_cap]:
            grade = grade_cap

    return HeadersAuditData(
        grade=grade,  # type: ignore[arg-type]
        score=score,
        final_url=final_url,
        status_code=status_code,
        present_headers=present,
        missing_or_weak=findings,
        tls=tls,
        remediation=remediation,
    )


async def run_headers_audit(
    url: str,
    *,
    max_redirects: int = 3,
    dns_client: DNSClientProtocol | None = None,
    dns_resolver: DNSResolverFn | None = None,
    http_client: httpx.AsyncClient | None = None,
    insecure_http_client: httpx.AsyncClient | None = None,
    tls_inspector: TLSInspectorFn | None = None,
    dns_timeout_seconds: float = 2.5,
    http_timeout_seconds: float = 5.0,
    tls_timeout_seconds: float = 4.0,
    deadline_seconds: float = 12.0,
    allowed_ports: frozenset[int] | set[int] | list[int] | None = None,
    user_agent: str = "PerimeterReliabilityAPI/1.1",
) -> ServiceResult[HeadersAuditData]:
    """Run IP-pinned, SSRF-protected header fetch + TLS metadata audit under a wall-clock deadline."""
    warnings: list[str] = []
    degraded = False
    current_url = url
    visited: set[str] = set()

    owns_client = http_client is None
    owns_insecure = insecure_http_client is None
    client = http_client or httpx.AsyncClient(
        trust_env=False,
        timeout=httpx.Timeout(connect=3.0, read=http_timeout_seconds, write=3.0, pool=2.0),
        limits=httpx.Limits(max_keepalive_connections=0),
        follow_redirects=False,
        verify=get_verified_ssl_context(),
        headers={"User-Agent": user_agent},
    )
    insecure_client = insecure_http_client

    final_status = 0
    final_headers: list[tuple[str, str]] = []
    final_tls = TLSSummary(https=False, available=False)

    try:
        async with asyncio.timeout(deadline_seconds):
            for hop in range(max_redirects + 1):
                outcome = await validate_single_url(
                    current_url,
                    dns_client=dns_client,
                    dns_resolver=dns_resolver,
                    dns_timeout_seconds=dns_timeout_seconds,
                    allowed_ports=allowed_ports,
                )
                if not outcome.safe:
                    if outcome.dns_error and outcome.blocked_reasons == ["dns_lookup_error"]:
                        raise UpstreamFetchError("DNS lookup timed out while validating target URL.")
                    raise SSRFBlockedError(current_url, outcome.blocked_reasons, outcome.resolved_ips)

                validated_ip = outcome.resolved_ips[0]
                parsed = urlsplit(current_url)
                is_https = parsed.scheme.lower() == "https"
                hop_port = parsed.port or (443 if is_https else 80)
                hop_host = outcome.ascii_host or parsed.hostname or validated_ip

                # Inspect TLS first on HTTPS hops so invalid certs still get audited (R12)
                use_insecure = False
                if is_https:
                    if tls_inspector is not None:
                        hop_tls = await tls_inspector(validated_ip, hop_port, hop_host)
                    else:
                        hop_tls = await inspect_tls_metadata(
                            validated_ip,
                            hop_port,
                            hop_host,
                            timeout_seconds=tls_timeout_seconds,
                        )
                    final_tls = hop_tls
                    if hop_tls.valid is False:
                        use_insecure = True
                        if hop_tls.error:
                            warnings.append(hop_tls.error)
                    elif not hop_tls.available and hop_tls.error:
                        warnings.append(hop_tls.error)
                else:
                    final_tls = TLSSummary(https=False, available=False)

                active_client = client
                if use_insecure:
                    if insecure_client is None:
                        insecure_client = httpx.AsyncClient(
                            trust_env=False,
                            timeout=httpx.Timeout(connect=3.0, read=http_timeout_seconds, write=3.0, pool=2.0),
                            limits=httpx.Limits(max_keepalive_connections=0),
                            follow_redirects=False,
                            verify=get_insecure_ssl_context(),
                            headers={"User-Agent": user_agent},
                        )
                    active_client = insecure_client

                visited.add(current_url)
                try:
                    async with pinned_request(
                        active_client,
                        current_url,
                        validated_ip,
                        method="GET",
                        fallback_get_on_405=False,
                    ) as response:
                        final_status = response.status_code
                        final_headers = list(response.headers.multi_items())
                        location = response.headers.get("location")
                except (httpx.TimeoutException, httpx.HTTPError) as exc:
                    raise UpstreamFetchError(
                        f"Failed to fetch headers from target URL: {type(exc).__name__}"
                    ) from exc

                if final_status in REDIRECT_STATUS_CODES and location:
                    next_url = urljoin(current_url, location.strip())
                    if next_url in visited:
                        warnings.append(
                            "Redirect loop encountered while auditing headers; audited last non-looping response."
                        )
                        break
                    if hop >= max_redirects:
                        warnings.append(f"Stopped following redirects after {max_redirects} hops.")
                        break
                    current_url = next_url
                    continue
                break
    except TimeoutError as exc:
        raise UpstreamFetchError(
            f"Headers audit exceeded wall-clock deadline of {deadline_seconds}s."
        ) from exc
    finally:
        if owns_client:
            await client.aclose()
        if owns_insecure and insecure_client is not None:
            await insecure_client.aclose()

    audit = audit_security_headers(
        final_url=current_url,
        status_code=final_status,
        headers=final_headers,
        tls=final_tls,
    )
    if final_tls.https and not final_tls.available:
        degraded = True

    return ServiceResult(data=audit, warnings=warnings, degraded=degraded)
