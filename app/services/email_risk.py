"""Deterministic email risk scoring: syntax (incl. SMTPUTF8), alias canonicalization, typo checks, MX & RDAP.

Key correctness properties:
- Three-state DNS MX lookup: timeouts/errors return ``has_mx=None`` + ``degraded=True`` + warning
  without penalizing +35 or poisoning the cache (C6).
- Restricts ``+tag`` stripping in ``normalized_email`` to ``SUBADDRESS_PLUS_DOMAINS`` while still
  reporting ``has_alias_tag`` for all domains (R5).
- Accepts RFC 6531 SMTPUTF8 non-ASCII local parts with ``smtputf8_required`` signal & moderate risk
  instead of scoring them invalid/100 (R14).
- Tightened typo detector: SLD-length threshold, curated allowlist of real nearby domains, and
  MX/RDAP awareness so valid corporate domains are never penalized (R4).
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Awaitable, Callable

import httpx

from app.cache.redis_client import RedisCacheClient
from app.schemas.email import EmailRiskData
from app.services.dns_client import (
    DNSClient,
    DNSClientProtocol,
    DNSResult,
    build_default_resolver,
    dns_found,
    dns_nx,
)
from app.services.domain_utils import DOMAIN_LABEL_RE, to_ascii_host
from app.services.rdap import RDAPInfo, fetch_rdap_info
from app.services.result import ServiceResult

MXResolverFn = Callable[[str], Awaitable[list[str] | DNSResult]]
RDAPFetcherFn = Callable[[str], Awaitable[ServiceResult[RDAPInfo | None] | tuple[RDAPInfo | None, list[str]]]]

LOCAL_PART_ASCII_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$"
)
_DISALLOWED_LOCAL_CHARS = frozenset(' "(),:;<>@[\\]')

GMAIL_FAMILY_DOMAINS = frozenset({"gmail.com", "googlemail.com"})

# Providers known to support '+' subaddressing (R5)
SUBADDRESS_PLUS_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "hotmail.co.uk",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "fastmail.com",
        "hey.com",
        "zoho.com",
        "zohomail.com",
    }
)

COMMON_TYPO_PROVIDERS: tuple[str, ...] = (
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "zoho.com",
    "gmx.com",
    "yandex.com",
    "fastmail.com",
    "mail.com",
    "msn.com",
    "comcast.net",
)

# Legitimate domains within edit distance 1 of a common provider (R4)
TYPO_ALLOWLIST_DOMAINS = frozenset(
    {
        "aon.com",
        "email.com",
        "line.com",
        "mail.co",
        "msm.com",
        "aim.com",
        "ibm.com",
        "aws.com",
        "box.com",
        "fox.com",
        "vox.com",
        "mac.com",
        "live.co",
        "zoho.eu",
        "gmx.de",
        "gmx.net",
        "gmx.at",
        "gmx.ch",
        "mail.de",
        "mail.ru",
        "mail.uk",
        "pm.me",
        "me.uk",
        "tuta.com",
        "tuta.io",
        "proton.com",
    }
)

FREE_PROVIDER_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "hotmail.co.uk",
        "live.com",
        "msn.com",
        "yahoo.com",
        "yahoo.co.uk",
        "ymail.com",
        "rocketmail.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "aol.com",
        "zoho.com",
        "zohomail.com",
        "gmx.com",
        "gmx.net",
        "gmx.de",
        "mail.com",
        "yandex.com",
        "yandex.ru",
        "fastmail.com",
        "tutanota.com",
        "tuta.io",
        "hey.com",
        "qq.com",
        "163.com",
        "126.com",
        "mail.ru",
        "web.de",
        "freenet.de",
        "rediffmail.com",
        "comcast.net",
    }
)

ROLE_LOCAL_PARTS = frozenset(
    {
        "abuse",
        "account",
        "accounting",
        "accounts",
        "admin",
        "administrator",
        "alerts",
        "billing",
        "careers",
        "compliance",
        "contact",
        "customerservice",
        "devops",
        "do-not-reply",
        "donotreply",
        "enquiries",
        "feedback",
        "finance",
        "hello",
        "help",
        "helpdesk",
        "hi",
        "hostmaster",
        "hr",
        "info",
        "inquiries",
        "it",
        "jobs",
        "legal",
        "mail",
        "mailer-daemon",
        "marketing",
        "media",
        "newsletter",
        "no-reply",
        "noreply",
        "notifications",
        "office",
        "ops",
        "orders",
        "postmaster",
        "press",
        "privacy",
        "returns",
        "root",
        "sales",
        "security",
        "service",
        "services",
        "shipping",
        "support",
        "sysadmin",
        "team",
        "webmaster",
    }
)

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "disposable_domains.json"


@lru_cache(maxsize=1)
def load_disposable_domains() -> frozenset[str]:
    """Load versioned local disposable email domain blocklist (preloaded during startup)."""
    with DATA_PATH.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    domains = payload.get("domains", [])
    return frozenset(str(d).strip().lower() for d in domains if str(d).strip())


def is_disposable_domain(domain: str) -> bool:
    """Check exact domain and parent domains against the local disposable blocklist."""
    blocklist = load_disposable_domains()
    parts = domain.lower().strip(".").split(".")
    for idx in range(len(parts) - 1):
        candidate = ".".join(parts[idx:])
        if candidate in blocklist:
            return True
    return False


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) edit distance."""
    len_a, len_b = len(a), len(b)
    if a == b:
        return 0
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[len_a][len_b]


def suggest_domain_typo(domain: str) -> str | None:
    """Return closest common provider domain when edit distance indicates a likely typo (R4)."""
    normalized = domain.lower().strip(".")
    if (
        normalized in FREE_PROVIDER_DOMAINS
        or normalized in TYPO_ALLOWLIST_DOMAINS
        or is_disposable_domain(normalized)
    ):
        return None

    best_provider: str | None = None
    best_distance = 3

    for provider in COMMON_TYPO_PROVIDERS:
        provider_sld = provider.split(".", 1)[0]
        max_allowed = 2 if len(provider_sld) >= 6 else 1
        if abs(len(normalized) - len(provider)) > max_allowed:
            continue
        dist = damerau_levenshtein(normalized, provider)
        if 0 < dist <= max_allowed and dist < best_distance:
            best_distance = dist
            best_provider = provider

    return best_provider


def _is_valid_smtputf8_local(local_part: str) -> bool:
    """Validate RFC 6531 unquoted non-ASCII local part (no whitespace, controls, or bad dots)."""
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        return False
    for ch in local_part:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or ch in _DISALLOWED_LOCAL_CHARS or ch.isspace():
            return False
    return True


def validate_and_split_email(email: str) -> tuple[bool, str, str, bool]:
    """Validate email syntax (ASCII + RFC 6531 SMTPUTF8) and return (valid, local, ascii_domain, is_smtputf8)."""
    cleaned = email.strip()
    if not cleaned or len(cleaned) > 254 or cleaned.count("@") != 1:
        return False, "", "", False

    local_part, raw_domain = cleaned.split("@", 1)
    if not local_part or len(local_part.encode("utf-8")) > 64 or not raw_domain:
        return False, "", "", False

    is_smtputf8 = False
    if local_part.isascii():
        if not LOCAL_PART_ASCII_RE.match(local_part):
            return False, "", "", False
    else:
        if not _is_valid_smtputf8_local(local_part):
            return False, "", "", False
        is_smtputf8 = True

    raw_domain = raw_domain.strip().rstrip(".")
    if not raw_domain or raw_domain.startswith(".") or ".." in raw_domain:
        return False, "", "", False

    try:
        ascii_domain = to_ascii_host(raw_domain)
    except ValueError:
        return False, "", "", False

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False, "", "", False

    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            return False, "", "", False

    tld = labels[-1]
    if len(tld) < 2 or (not tld.isalpha() and not tld.startswith("xn--")):
        return False, "", "", False

    return True, local_part, ascii_domain, is_smtputf8


def normalize_email_address(local_part: str, domain: str) -> tuple[str, bool, str]:
    """Return (normalized_email, has_alias_tag, role_check_local).

    Only strips ``+tag`` in ``normalized_email`` for ``SUBADDRESS_PLUS_DOMAINS`` (R5).
    Strips dots and canonicalizes ``googlemail.com`` -> ``gmail.com`` for Gmail-family domains.
    """
    local_lower = local_part.lower()
    domain_lower = domain.lower()

    has_alias_tag = "+" in local_lower
    base_before_plus = local_lower.split("+", 1)[0]

    canonical_domain = "gmail.com" if domain_lower in GMAIL_FAMILY_DOMAINS else domain_lower
    if domain_lower in GMAIL_FAMILY_DOMAINS:
        canonical_local = base_before_plus.replace(".", "")
    elif domain_lower in SUBADDRESS_PLUS_DOMAINS:
        canonical_local = base_before_plus
    else:
        canonical_local = local_lower

    return f"{canonical_local}@{canonical_domain}", has_alias_tag, base_before_plus


async def _resolve_mx(
    domain: str,
    *,
    dns_client: DNSClientProtocol | None,
    mx_resolver: MXResolverFn | None,
    dns_timeout_seconds: float,
) -> DNSResult:
    if mx_resolver is not None:
        raw = await mx_resolver(domain)
        if isinstance(raw, DNSResult):
            return raw
        return dns_found(raw) if raw else dns_nx()
    if dns_client is not None:
        return await dns_client.mx(domain)
    client = DNSClient(
        resolver=build_default_resolver(dns_timeout_seconds),
        timeout_seconds=dns_timeout_seconds,
    )
    return await client.mx(domain)


async def evaluate_email_risk(
    email: str,
    *,
    include_rdap: bool = True,
    cache: RedisCacheClient | None = None,
    cache_ttl_mx_seconds: int = 3600,
    cache_ttl_rdap_seconds: int = 86400,
    rdap_not_found_cache_seconds: int = 3600,
    rdap_rate_limit_cache_seconds: int = 60,
    dns_timeout_seconds: float = 2.5,
    rdap_deadline_seconds: float = 5.0,
    rdap_max_response_bytes: int = 262_144,
    rdap_base_url: str = "https://rdap.org/domain",
    user_agent: str = "PerimeterReliabilityAPI/1.1",
    dns_client: DNSClientProtocol | None = None,
    mx_resolver: MXResolverFn | None = None,
    rdap_fetcher: RDAPFetcherFn | None = None,
    rdap_http_client: httpx.AsyncClient | None = None,
) -> ServiceResult[EmailRiskData]:
    """Evaluate email validity, normalization, typo hints, disposable/role signals, MX, and RDAP age."""
    warnings: list[str] = []
    signals: list[str] = []
    degraded = False

    valid_syntax, local_part, domain, is_smtputf8 = validate_and_split_email(email)
    if not valid_syntax:
        return ServiceResult(
            data=EmailRiskData(
                valid_syntax=False,
                normalized_email=None,
                has_alias_tag=False,
                suggested_email=None,
                disposable=False,
                free_provider=False,
                role_account=False,
                has_mx=False,
                domain_age_days=None,
                domain_registered_at=None,
                risk_score=100,
                signals=["invalid_syntax"],
            ),
            warnings=warnings,
            degraded=False,
        )

    normalized_email, has_alias_tag, role_local = normalize_email_address(local_part, domain)
    disposable = is_disposable_domain(domain)
    free_provider = domain in FREE_PROVIDER_DOMAINS
    role_account = role_local in ROLE_LOCAL_PARTS

    # Three-state DNS MX lookup (cached ONLY when authoritative, never on transient DNS error)
    has_mx: bool | None = None
    mx_cache_key = cache.make_key("mx", domain) if cache else None
    cached_mx = await cache.get_json(mx_cache_key) if (cache and mx_cache_key) else None
    if isinstance(cached_mx, dict) and "has_mx" in cached_mx:
        has_mx = bool(cached_mx["has_mx"])
    elif isinstance(cached_mx, list):
        has_mx = len(cached_mx) > 0
    else:
        mx_res = await _resolve_mx(
            domain,
            dns_client=dns_client,
            mx_resolver=mx_resolver,
            dns_timeout_seconds=dns_timeout_seconds,
        )
        if mx_res.is_error:
            has_mx = None
            degraded = True
            warnings.append(f"MX DNS lookup failed transiently ({mx_res.error}); has_mx is unknown.")
        else:
            has_mx = mx_res.has_records and not mx_res.null_mx
            if cache and mx_cache_key:
                await cache.set_json(mx_cache_key, {"has_mx": has_mx}, cache_ttl_mx_seconds)

    # Optional best-effort RDAP domain age lookup
    rdap_info: RDAPInfo | None = None
    domain_age_days: int | None = None
    domain_registered_at: str | None = None
    if include_rdap:
        if rdap_fetcher is not None:
            fetched = await rdap_fetcher(domain)
            if isinstance(fetched, ServiceResult):
                rdap_info = fetched.data
                warnings.extend(fetched.warnings)
                degraded = degraded or fetched.degraded
            else:
                rdap_info, rdap_warnings = fetched
                warnings.extend(rdap_warnings)
        else:
            rdap_res = await fetch_rdap_info(
                domain,
                cache=cache,
                cache_ttl_seconds=cache_ttl_rdap_seconds,
                not_found_cache_seconds=rdap_not_found_cache_seconds,
                rate_limit_cache_seconds=rdap_rate_limit_cache_seconds,
                deadline_seconds=rdap_deadline_seconds,
                max_response_bytes=rdap_max_response_bytes,
                base_url=rdap_base_url,
                user_agent=user_agent,
                http_client=rdap_http_client,
            )
            rdap_info = rdap_res.data
            warnings.extend(rdap_res.warnings)
            degraded = degraded or rdap_res.degraded

        if rdap_info is not None:
            domain_age_days = rdap_info.domain_age_days
            domain_registered_at = rdap_info.registered_at

    # Typo detection with MX / RDAP awareness (R4)
    candidate_typo = suggest_domain_typo(domain)
    suggested_email: str | None = None
    typo_penalty = 0
    if candidate_typo is not None:
        if has_mx is False:
            suggested_email = f"{local_part.lower()}@{candidate_typo}"
            typo_penalty = 25
        elif has_mx is True and rdap_info is not None and rdap_info.domain_age_days is not None:
            # Working mail server + active registration -> suppress false positive
            suggested_email = None
        else:
            # Either MX unknown or RDAP absent: surface suggestion without penalizing working MX
            suggested_email = f"{local_part.lower()}@{candidate_typo}"
            typo_penalty = 0 if has_mx is True else 15

    # Deterministic weighted risk scoring
    score = 0
    if is_smtputf8:
        score += 15
        signals.append("smtputf8_required")
    if disposable:
        score += 65
        signals.append("disposable_domain")
    if has_mx is False:
        score += 35
        signals.append("no_mx_records")
    if suggested_email is not None:
        score += typo_penalty
        signals.append("domain_typo_suspected")
    if domain_age_days is not None:
        if domain_age_days < 30:
            score += 30
            signals.append("newly_registered_domain_lt_30d")
        elif domain_age_days < 90:
            score += 15
            signals.append("newly_registered_domain_lt_90d")
    if role_account:
        score += 15
        signals.append("role_account")
    if has_alias_tag:
        score += 5
        signals.append("alias_tag_present")
    if free_provider:
        score += 5
        signals.append("free_provider")

    return ServiceResult(
        data=EmailRiskData(
            valid_syntax=True,
            normalized_email=normalized_email,
            has_alias_tag=has_alias_tag,
            suggested_email=suggested_email,
            disposable=disposable,
            free_provider=free_provider,
            role_account=role_account,
            has_mx=has_mx,
            domain_age_days=domain_age_days,
            domain_registered_at=domain_registered_at,
            risk_score=min(100, max(0, score)),
            signals=signals,
        ),
        warnings=warnings,
        degraded=degraded,
    )
