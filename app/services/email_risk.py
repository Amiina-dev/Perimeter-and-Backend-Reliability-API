"""Deterministic email risk scoring: syntax, alias normalization, typo detection, disposable/role checks, MX & RDAP."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import idna

from app.cache.redis_client import RedisCacheClient
from app.schemas.email import EmailRiskData
from app.services.rdap import RDAPInfo, fetch_rdap_info

MXResolverFn = Callable[[str], Awaitable[list[str]]]
RDAPFetcherFn = Callable[[str], Awaitable[tuple[RDAPInfo | None, list[str]]]]

LOCAL_PART_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$"
)
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

GMAIL_FAMILY_DOMAINS = frozenset({"gmail.com", "googlemail.com"})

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
    """Load versioned local disposable email domain blocklist."""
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
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)  # transposition
            dp[i][j] = best
    return dp[len_a][len_b]


def suggest_domain_typo(domain: str) -> str | None:
    """Return the closest common provider domain when edit distance <= 2 indicates a likely typo."""
    normalized = domain.lower().strip(".")
    if normalized in FREE_PROVIDER_DOMAINS or is_disposable_domain(normalized):
        return None

    best_provider: str | None = None
    best_distance = 3

    for provider in COMMON_TYPO_PROVIDERS:
        max_allowed = 1 if len(provider) <= 7 else 2
        if abs(len(normalized) - len(provider)) > max_allowed:
            continue
        dist = damerau_levenshtein(normalized, provider)
        if 0 < dist <= max_allowed and dist < best_distance:
            best_distance = dist
            best_provider = provider

    return best_provider


def validate_and_split_email(email: str) -> tuple[bool, str, str]:
    """Perform RFC-style syntax validation and return (valid, local_part, ascii_domain)."""
    cleaned = email.strip()
    if not cleaned or len(cleaned) > 254 or cleaned.count("@") != 1:
        return False, "", ""

    local_part, raw_domain = cleaned.split("@", 1)
    if not local_part or len(local_part) > 64 or not raw_domain:
        return False, "", ""

    if not LOCAL_PART_RE.match(local_part):
        return False, "", ""

    raw_domain = raw_domain.strip().rstrip(".")
    if not raw_domain or raw_domain.startswith(".") or ".." in raw_domain:
        return False, "", ""

    try:
        ascii_domain = idna.encode(raw_domain.lower()).decode("ascii")
    except idna.IDNAError:
        return False, "", ""

    if len(ascii_domain) > 253:
        return False, "", ""

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False, "", ""

    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            return False, "", ""

    tld = labels[-1]
    if len(tld) < 2 or (not tld.isalpha() and not tld.startswith("xn--")):
        return False, "", ""

    return True, local_part, ascii_domain


def normalize_email_address(local_part: str, domain: str) -> tuple[str, bool, str]:
    """Return (normalized_email, has_alias_tag, base_local_without_tag)."""
    local_lower = local_part.lower()
    domain_lower = domain.lower()

    has_alias_tag = "+" in local_lower
    base_local = local_lower.split("+", 1)[0]

    canonical_domain = "gmail.com" if domain_lower in GMAIL_FAMILY_DOMAINS else domain_lower
    if domain_lower in GMAIL_FAMILY_DOMAINS:
        canonical_local = base_local.replace(".", "")
    else:
        canonical_local = base_local

    return f"{canonical_local}@{canonical_domain}", has_alias_tag, base_local


async def default_mx_resolver(domain: str, timeout_seconds: float = 3.0) -> list[str]:
    """Resolve MX records for a domain; ignore RFC 7505 null MX ('.')."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds
    try:
        answers = await resolver.resolve(domain, "MX", lifetime=timeout_seconds)
        exchanges: list[str] = []
        for rdata in answers:
            exchange = str(rdata.exchange).strip().rstrip(".").lower()
            if exchange:
                exchanges.append(exchange)
        return exchanges
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return []


async def evaluate_email_risk(
    email: str,
    *,
    include_rdap: bool = True,
    cache: RedisCacheClient | None = None,
    cache_ttl_mx_seconds: int = 3600,
    cache_ttl_rdap_seconds: int = 86400,
    dns_timeout_seconds: float = 3.0,
    rdap_timeout_seconds: float = 4.0,
    user_agent: str = "PerimeterReliabilityAPI/1.0",
    mx_resolver: MXResolverFn | None = None,
    rdap_fetcher: RDAPFetcherFn | None = None,
) -> tuple[EmailRiskData, list[str]]:
    """Evaluate email validity, normalization, typo hints, disposable/role signals, MX, and RDAP age."""
    warnings: list[str] = []
    signals: list[str] = []

    valid_syntax, local_part, domain = validate_and_split_email(email)
    if not valid_syntax:
        return (
            EmailRiskData(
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
            warnings,
        )

    normalized_email, has_alias_tag, base_local = normalize_email_address(local_part, domain)
    disposable = is_disposable_domain(domain)
    free_provider = domain in FREE_PROVIDER_DOMAINS
    role_account = base_local in ROLE_LOCAL_PARTS

    suggested_domain = suggest_domain_typo(domain)
    suggested_email = f"{local_part.lower()}@{suggested_domain}" if suggested_domain else None

    # DNS MX lookup (cached when cache is provided)
    mx_records: list[str] | None = None
    mx_cache_key = cache.make_key("mx", domain) if cache else None
    if cache and mx_cache_key:
        cached_mx = await cache.get_json(mx_cache_key)
        if isinstance(cached_mx, list):
            mx_records = [str(x) for x in cached_mx]

    if mx_records is None:
        resolver_fn = mx_resolver or (lambda d: default_mx_resolver(d, timeout_seconds=dns_timeout_seconds))
        mx_records = await resolver_fn(domain)
        if cache and mx_cache_key:
            await cache.set_json(mx_cache_key, mx_records, cache_ttl_mx_seconds)

    has_mx = len(mx_records) > 0

    # Optional best-effort RDAP domain age lookup
    domain_age_days: int | None = None
    domain_registered_at: str | None = None
    if include_rdap:
        if rdap_fetcher is not None:
            rdap_info, rdap_warnings = await rdap_fetcher(domain)
        else:
            rdap_info, rdap_warnings = await fetch_rdap_info(
                domain,
                cache=cache,
                cache_ttl_seconds=cache_ttl_rdap_seconds,
                timeout_seconds=rdap_timeout_seconds,
                user_agent=user_agent,
            )
        warnings.extend(rdap_warnings)
        if rdap_info is not None:
            domain_age_days = rdap_info.domain_age_days
            domain_registered_at = rdap_info.registered_at

    # Deterministic weighted risk scoring
    score = 0
    if disposable:
        score += 65
        signals.append("disposable_domain")
    if not has_mx:
        score += 35
        signals.append("no_mx_records")
    if suggested_email is not None:
        score += 25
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

    risk_score = min(100, max(0, score))

    return (
        EmailRiskData(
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
            risk_score=risk_score,
            signals=signals,
        ),
        warnings,
    )
