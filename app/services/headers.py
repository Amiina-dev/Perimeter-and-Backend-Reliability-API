"""SSRF-safe HTTP security headers and TLS metadata audit service."""

from __future__ import annotations

import asyncio
import re
import ssl
from datetime import datetime, timezone
from typing import Awaitable, Callable, Mapping
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509

from app.schemas.url import HeaderFinding, HeadersAuditData, TLSSummary
from app.services.ssrf import DNSResolverFn, REDIRECT_STATUS_CODES, validate_single_url

TLSInspectorFn = Callable[[str, int], Awaitable[TLSSummary]]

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
    """Raised when the remote public server cannot be reached."""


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


async def inspect_tls_metadata(
    hostname: str,
    port: int = 443,
    *,
    timeout_seconds: float = 4.0,
    now: datetime | None = None,
) -> TLSSummary:
    """Perform a lightweight TLS handshake and parse peer certificate expiry/issuer."""
    reference_now = now or datetime.now(timezone.utc)
    ctx = ssl.create_default_context()
    writer: asyncio.StreamWriter | None = None

    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(hostname, port, ssl=ctx, server_hostname=hostname),
            timeout=timeout_seconds,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        protocol = ssl_obj.version() if ssl_obj else None
        der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None

        if not der_cert:
            return TLSSummary(
                https=True,
                available=False,
                valid=True,
                protocol=protocol,
                error="Peer certificate unavailable.",
            )

        cert = x509.load_der_x509_certificate(der_cert)
        not_after = cert.not_valid_after_utc
        days_until_expiry = (not_after - reference_now).days
        issuer_cn = cert.issuer.rfc4514_string()
        subject_cn = cert.subject.rfc4514_string()

        return TLSSummary(
            https=True,
            available=True,
            valid=days_until_expiry >= 0,
            protocol=protocol,
            issuer=issuer_cn,
            subject=subject_cn,
            expires_at=not_after.isoformat(),
            days_until_expiry=days_until_expiry,
        )
    except ssl.SSLCertVerificationError as exc:
        return TLSSummary(
            https=True,
            available=True,
            valid=False,
            error=f"TLS certificate verification failed: {exc.verify_message}",
        )
    except (ssl.SSLError, asyncio.TimeoutError, OSError) as exc:
        return TLSSummary(
            https=True,
            available=False,
            valid=None,
            error=f"TLS inspection unavailable: {type(exc).__name__}",
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:  # noqa: BLE001
                pass


def audit_security_headers(
    *,
    final_url: str,
    status_code: int,
    headers: Mapping[str, str],
    tls: TLSSummary,
) -> HeadersAuditData:
    """Deterministically score HTTP security headers and TLS posture (0-100, A-F)."""
    normalized_headers = {k.lower(): v.strip() for k, v in headers.items()}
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
        if key in normalized_headers:
            present[key] = normalized_headers[key]

    # 1. Strict-Transport-Security (20 pts)
    hsts = normalized_headers.get("strict-transport-security")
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
    elif not hsts:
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
        match = HSTS_MAX_AGE_RE.search(hsts)
        max_age = int(match.group(1)) if match else 0
        if max_age < 31_536_000:
            score -= 10
            findings.append(
                HeaderFinding(
                    header="Strict-Transport-Security",
                    status="weak",
                    severity="medium",
                    current_value=hsts,
                    issue=f"HSTS max-age ({max_age}s) is below recommended 31536000s (1 year).",
                )
            )
            remediation.append("Increase HSTS max-age to at least 31536000 seconds (1 year).")

    # 2. Content-Security-Policy (25 pts)
    csp = normalized_headers.get("content-security-policy")
    csp_directives = _parse_csp_directives(csp) if csp else {}
    if not csp:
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
        csp_issues: list[str] = []
        script_or_default = " ".join(
            [csp_directives.get("default-src", ""), csp_directives.get("script-src", "")]
        ).lower()
        if "'unsafe-inline'" in script_or_default:
            csp_issues.append("allows 'unsafe-inline'")
        if "'unsafe-eval'" in script_or_default:
            csp_issues.append("allows 'unsafe-eval'")
        if re.search(r"(?:^|\s)\*(?:\s|$)", script_or_default):
            csp_issues.append("contains wildcard '*' source")
        if "default-src" not in csp_directives and "script-src" not in csp_directives:
            csp_issues.append("missing default-src/script-src fallback")

        if csp_issues:
            score -= 12
            findings.append(
                HeaderFinding(
                    header="Content-Security-Policy",
                    status="weak",
                    severity="medium",
                    current_value=csp[:256],
                    issue=f"Weak Content-Security-Policy: {', '.join(csp_issues)}.",
                )
            )
            remediation.append(
                "Harden Content-Security-Policy by removing 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources."
            )

    # 3. X-Frame-Options (15 pts; satisfied by CSP frame-ancestors too)
    xfo = normalized_headers.get("x-frame-options")
    has_frame_ancestors = "frame-ancestors" in csp_directives and "*" not in csp_directives["frame-ancestors"]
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
    xcto = normalized_headers.get("x-content-type-options")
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
    ref_policy = normalized_headers.get("referrer-policy")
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
    perm_policy = normalized_headers.get("permissions-policy")
    if not perm_policy:
        score -= 10
        findings.append(
            HeaderFinding(
                header="Permissions-Policy",
                status="missing",
                severity="low",
                issue="Missing Permissions-Policy header.",
            )
        )
        remediation.append("Add Permissions-Policy restricting unused browser features (camera=(), microphone=(), geolocation=()).")

    # 7. Wildcard CORS check
    acao = normalized_headers.get("access-control-allow-origin")
    acac = normalized_headers.get("access-control-allow-credentials", "").lower()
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
    dns_resolver: DNSResolverFn | None = None,
    http_client: httpx.AsyncClient | None = None,
    tls_inspector: TLSInspectorFn | None = None,
    dns_timeout_seconds: float = 3.0,
    http_timeout_seconds: float = 6.0,
    tls_timeout_seconds: float = 4.0,
    user_agent: str = "PerimeterReliabilityAPI/1.0",
) -> tuple[HeadersAuditData, list[str]]:
    """Run SSRF-protected header fetch + TLS metadata audit."""
    warnings: list[str] = []
    current_url = url
    visited: set[str] = set()

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(http_timeout_seconds),
        follow_redirects=False,
        headers={"User-Agent": user_agent},
    )

    final_status = 0
    final_headers: dict[str, str] = {}

    try:
        for hop in range(max_redirects + 1):
            safe, _, resolved_ips, blocked_reasons = await validate_single_url(
                current_url,
                dns_resolver=dns_resolver,
                dns_timeout_seconds=dns_timeout_seconds,
            )
            if not safe:
                raise SSRFBlockedError(current_url, blocked_reasons, resolved_ips)

            visited.add(current_url)
            try:
                async with client.stream("GET", current_url) as response:
                    final_status = response.status_code
                    final_headers = dict(response.headers)
                    location = response.headers.get("location")
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                raise UpstreamFetchError(
                    f"Failed to fetch headers from target URL: {type(exc).__name__}"
                ) from exc

            if final_status in REDIRECT_STATUS_CODES and location:
                next_url = urljoin(current_url, location.strip())
                if next_url in visited:
                    warnings.append("Redirect loop encountered while auditing headers; audited last non-looping response.")
                    break
                if hop >= max_redirects:
                    warnings.append(f"Stopped following redirects after {max_redirects} hops.")
                    break
                current_url = next_url
                continue
            break
    finally:
        if owns_client:
            await client.aclose()

    parsed_final = urlsplit(current_url)
    if parsed_final.scheme.lower() == "https" and parsed_final.hostname:
        port = parsed_final.port or 443
        if tls_inspector is not None:
            tls = await tls_inspector(parsed_final.hostname, port)
        else:
            tls = await inspect_tls_metadata(
                parsed_final.hostname,
                port,
                timeout_seconds=tls_timeout_seconds,
            )
        if not tls.available and tls.error:
            warnings.append(tls.error)
    else:
        tls = TLSSummary(https=False, available=False)

    audit = audit_security_headers(
        final_url=current_url,
        status_code=final_status,
        headers=final_headers,
        tls=tls,
    )
    return audit, warnings
