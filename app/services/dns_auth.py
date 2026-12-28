"""Domain authentication posture service: SPF (with RFC 7208 10-lookup counter), DMARC, DKIM, MX, and RDAP."""

from __future__ import annotations

import re
from typing import Awaitable, Callable
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import idna

from app.cache.redis_client import RedisCacheClient
from app.schemas.domain import (
    DEFAULT_DKIM_SELECTORS,
    DMARCPosture,
    DomainAuthPostureData,
    RDAPSummary,
    SPFPosture,
)
from app.services.email_risk import default_mx_resolver
from app.services.rdap import RDAPInfo, fetch_rdap_info

TXTResolverFn = Callable[[str], Awaitable[list[str]]]
MXResolverFn = Callable[[str], Awaitable[list[str]]]
RDAPFetcherFn = Callable[[str], Awaitable[tuple[RDAPInfo | None, list[str]]]]

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
DMARC_PREFIX_RE = re.compile(r"^v=DMARC1(?:\s*;|\s|$)", re.IGNORECASE)

MAX_SPF_RECURSION_DEPTH = 10
MAX_SPF_TOTAL_LOOKUPS_CAP = 25

ALL_POLICY_MAP = {
    "-all": "fail",
    "~all": "softfail",
    "?all": "neutral",
    "+all": "pass",
    "all": "pass",
}


def normalize_domain(raw_input: str) -> str:
    """Normalize a domain or URL: strip scheme/path/port, lowercase, and punycode-encode."""
    value = raw_input.strip()
    if not value:
        raise ValueError("Domain must not be empty.")

    if "://" in value:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
    else:
        # Strip path, query, fragment, and optional port
        host = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host:
            host = host.rsplit("@", 1)[-1]
        if ":" in host:
            host = host.split(":", 1)[0]

    host = host.strip().lower().rstrip(".")
    if not host or ".." in host or host.startswith("."):
        raise ValueError(f"Invalid domain '{raw_input}'.")

    try:
        ascii_domain = idna.encode(host).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid internationalized domain '{raw_input}'.") from exc

    if len(ascii_domain) > 253:
        raise ValueError("Domain exceeds maximum length of 253 characters.")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain '{raw_input}' must include a top-level domain.")

    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid domain label '{label}' in '{raw_input}'.")

    tld = labels[-1]
    if len(tld) < 2 or (not tld.isalpha() and not tld.startswith("xn--")):
        raise ValueError(f"Invalid top-level domain '{tld}' in '{raw_input}'.")

    return ascii_domain


async def default_txt_resolver(name: str, timeout_seconds: float = 3.0) -> list[str]:
    """Query TXT records and concatenate multi-string chunks per RFC 7208."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds
    try:
        answers = await resolver.resolve(name, "TXT", lifetime=timeout_seconds)
        records: list[str] = []
        for rdata in answers:
            if hasattr(rdata, "strings"):
                joined = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                records.append(joined)
            else:
                records.append(rdata.to_text().strip('"'))
        return records
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return []


def _extract_spf_records(txt_records: list[str]) -> list[str]:
    return [rec.strip() for rec in txt_records if SPF_PREFIX_RE.match(rec.strip())]


async def evaluate_spf(
    domain: str,
    *,
    txt_resolver: TXTResolverFn,
) -> SPFPosture:
    """Recursively evaluate SPF record and count RFC 7208 DNS-querying mechanisms with cycle protection."""
    root_txts = await txt_resolver(domain)
    root_spfs = _extract_spf_records(root_txts)

    if not root_spfs:
        return SPFPosture(present=False)

    permerror_reasons: list[str] = []
    if len(root_spfs) > 1:
        permerror_reasons.append("multiple_spf_records")

    root_record = root_spfs[0]
    root_tokens = root_record.split()[1:]
    mechanisms = list(root_tokens)

    all_tag: str | None = None
    for tok in root_tokens:
        lower = tok.lower()
        if lower in ALL_POLICY_MAP:
            all_tag = lower
            break

    lookup_count = 0
    cap_reached = False

    async def _walk(current_domain: str, record: str, stack: set[str], depth: int) -> None:
        nonlocal lookup_count, cap_reached

        if depth > MAX_SPF_RECURSION_DEPTH:
            permerror_reasons.append("spf_max_recursion_depth_exceeded")
            return

        tokens = record.split()[1:]
        has_all_at_level = any(t.lower() in ALL_POLICY_MAP for t in tokens)
        redirect_target: str | None = None

        for raw_token in tokens:
            if lookup_count >= MAX_SPF_TOTAL_LOOKUPS_CAP:
                cap_reached = True
                return

            token = raw_token.strip()
            if not token:
                continue

            lower = token.lower()

            # Modifiers (name=value)
            if "=" in lower and not lower.startswith(("ip4:", "ip6:", "include:", "exists:", "a:", "mx:", "ptr:")):
                mod_name, _, mod_val = lower.partition("=")
                if mod_name == "redirect" and mod_val:
                    redirect_target = mod_val.rstrip(".")
                continue

            # Strip optional qualifier (+, -, ~, ?)
            if lower[0] in {"+", "-", "~", "?"}:
                mech = lower[1:]
            else:
                mech = lower

            if mech.startswith("include:"):
                target = mech[len("include:"):].strip().rstrip(".")
                lookup_count += 1
                if not target:
                    permerror_reasons.append("spf_empty_include")
                    continue
                if target in stack:
                    permerror_reasons.append(f"spf_include_cycle:{target}")
                    continue
                if lookup_count >= MAX_SPF_TOTAL_LOOKUPS_CAP:
                    cap_reached = True
                    return
                sub_txts = await txt_resolver(target)
                sub_spfs = _extract_spf_records(sub_txts)
                if not sub_spfs:
                    permerror_reasons.append(f"spf_include_missing:{target}")
                    continue
                if len(sub_spfs) > 1:
                    permerror_reasons.append(f"spf_include_multiple_records:{target}")
                await _walk(target, sub_spfs[0], stack | {target}, depth + 1)

            elif mech == "a" or mech.startswith(("a:", "a/")):
                lookup_count += 1
            elif mech == "mx" or mech.startswith(("mx:", "mx/")):
                lookup_count += 1
            elif mech == "ptr" or mech.startswith("ptr:"):
                lookup_count += 1
            elif mech.startswith("exists:"):
                lookup_count += 1
            elif mech.startswith(("ip4:", "ip6:")) or mech == "all":
                continue

        # RFC 7208: redirect= applies when no 'all' mechanism is present at this level
        if redirect_target and not has_all_at_level and not cap_reached:
            lookup_count += 1
            if redirect_target in stack:
                permerror_reasons.append(f"spf_redirect_cycle:{redirect_target}")
                return
            if lookup_count >= MAX_SPF_TOTAL_LOOKUPS_CAP:
                cap_reached = True
                return
            sub_txts = await txt_resolver(redirect_target)
            sub_spfs = _extract_spf_records(sub_txts)
            if not sub_spfs:
                permerror_reasons.append(f"spf_redirect_missing:{redirect_target}")
                return
            if len(sub_spfs) > 1:
                permerror_reasons.append(f"spf_redirect_multiple_records:{redirect_target}")
            await _walk(redirect_target, sub_spfs[0], stack | {redirect_target}, depth + 1)

    await _walk(domain, root_record, {domain}, 0)

    if cap_reached:
        permerror_reasons.append("spf_lookup_evaluation_cap_reached")

    exceeds_limit = lookup_count > 10
    if exceeds_limit:
        permerror_reasons.append("spf_dns_lookup_limit_exceeded")

    deduped_permerrors = list(dict.fromkeys(permerror_reasons))
    policy = ALL_POLICY_MAP.get(all_tag, "none") if all_tag else ("redirect" if any(t.lower().startswith("redirect=") for t in root_tokens) else "none")

    return SPFPosture(
        present=True,
        record=root_record,
        policy=policy,
        all_tag=all_tag,
        dns_lookup_count=lookup_count,
        exceeds_limit=exceeds_limit,
        permerror_risk=len(deduped_permerrors) > 0,
        permerror_reasons=deduped_permerrors,
        mechanisms=mechanisms,
    )


def parse_dmarc_record(txt_records: list[str]) -> DMARCPosture:
    """Parse _dmarc TXT records into structured DMARC posture."""
    dmarc_records = [rec.strip() for rec in txt_records if DMARC_PREFIX_RE.match(rec.strip())]
    if not dmarc_records:
        return DMARCPosture(present=False)

    record = dmarc_records[0]
    tags: dict[str, str] = {}
    for raw_part in record.split(";"):
        part = raw_part.strip()
        if not part or "=" not in part:
            continue
        key, _, val = part.partition("=")
        tags[key.strip().lower()] = val.strip()

    pct: int | None = None
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
        except ValueError:
            pct = None

    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    return DMARCPosture(
        present=True,
        record=record,
        p=tags.get("p", "").lower() or None,
        sp=tags.get("sp", "").lower() or None,
        pct=pct,
        adkim=tags.get("adkim", "").lower() or None,
        aspf=tags.get("aspf", "").lower() or None,
        has_rua=len(rua) > 0,
        has_ruf=len(ruf) > 0,
        rua=rua,
        ruf=ruf,
    )


def _is_valid_dkim_txt(txt_records: list[str]) -> bool:
    for rec in txt_records:
        lower = rec.lower()
        if "v=dkim1" in lower or "p=" in lower:
            # RFC 6376: empty p= indicates a revoked key
            match = re.search(r"(?:^|[;\s])p\s*=\s*([^;\s]*)", rec, re.IGNORECASE)
            if match is None or match.group(1).strip():
                return True
    return False


def _compute_spoofing_risk_and_recommendations(
    spf: SPFPosture,
    dmarc: DMARCPosture,
    dkim_found: list[str],
    rdap: RDAPSummary | None,
) -> tuple[str, list[str]]:
    recommendations: list[str] = []

    if not spf.present:
        recommendations.append("Publish an SPF TXT record ending with '-all' or '~all' to authorize legitimate mail senders.")
    else:
        if spf.exceeds_limit:
            recommendations.append(
                f"Flatten or consolidate SPF includes: current lookup count is {spf.dns_lookup_count}, exceeding the RFC 7208 limit of 10."
            )
        if spf.permerror_risk and not spf.exceeds_limit:
            recommendations.append(
                f"Resolve SPF permerror conditions ({', '.join(spf.permerror_reasons)})."
            )
        if spf.policy in {"pass", "neutral", "none"}:
            recommendations.append(
                "Strengthen SPF terminal mechanism from '+all'/'?all'/missing to '~all' or '-all'."
            )
        if any(m.lower().lstrip("+-~?").startswith("ptr") for m in spf.mechanisms):
            recommendations.append("Remove deprecated 'ptr' mechanism from SPF record per RFC 7208.")

    if not dmarc.present:
        recommendations.append(
            "Publish a DMARC record at _dmarc.<domain> starting with p=quarantine or p=reject and aggregate reporting (rua=)."
        )
    else:
        if dmarc.p == "none":
            recommendations.append(
                "Upgrade DMARC policy from p=none (monitoring only) to p=quarantine or p=reject."
            )
        elif dmarc.p == "quarantine":
            recommendations.append("Consider upgrading DMARC policy from p=quarantine to p=reject once reports are clean.")
        if dmarc.pct is not None and dmarc.pct < 100:
            recommendations.append(f"Increase DMARC pct from {dmarc.pct} to 100 for full enforcement.")
        if not dmarc.has_rua:
            recommendations.append("Add a DMARC rua= URI to receive aggregate authentication failure reports.")

    if not dkim_found:
        recommendations.append(
            "Configure DKIM signing or verify custom DKIM selectors; none of the checked selectors returned an active key."
        )

    if rdap and rdap.domain_age_days is not None and rdap.domain_age_days < 30:
        recommendations.append(
            f"Domain was registered {rdap.domain_age_days} days ago; newly registered domains carry elevated impersonation/phishing risk."
        )

    # Determine overall spoofing risk deterministically
    if (not spf.present and not dmarc.present) or (spf.policy == "pass" and dmarc.p not in {"reject", "quarantine"}):
        risk = "critical"
    elif (
        not dmarc.present
        or dmarc.p == "none"
        or (spf.permerror_risk and dmarc.p != "reject")
        or not spf.present
    ):
        risk = "high"
    elif (
        dmarc.p == "quarantine"
        or (dmarc.pct is not None and dmarc.pct < 100)
        or spf.policy in {"neutral", "none"}
        or not dkim_found
    ):
        risk = "medium"
    else:
        risk = "low"

    return risk, recommendations


async def evaluate_domain_auth_posture(
    domain_input: str,
    *,
    selectors: list[str] | None = None,
    include_rdap: bool = True,
    cache: RedisCacheClient | None = None,
    cache_ttl_rdap_seconds: int = 86400,
    dns_timeout_seconds: float = 3.0,
    rdap_timeout_seconds: float = 4.0,
    user_agent: str = "PerimeterReliabilityAPI/1.0",
    txt_resolver: TXTResolverFn | None = None,
    mx_resolver: MXResolverFn | None = None,
    rdap_fetcher: RDAPFetcherFn | None = None,
) -> tuple[DomainAuthPostureData, list[str]]:
    """Evaluate SPF, DMARC, DKIM, MX, and optional RDAP posture for a domain."""
    warnings: list[str] = []
    domain = normalize_domain(domain_input)
    active_selectors = selectors if selectors is not None else list(DEFAULT_DKIM_SELECTORS)

    txt_fn = txt_resolver or (lambda name: default_txt_resolver(name, timeout_seconds=dns_timeout_seconds))
    mx_fn = mx_resolver or (lambda name: default_mx_resolver(name, timeout_seconds=dns_timeout_seconds))

    spf = await evaluate_spf(domain, txt_resolver=txt_fn)
    dmarc_txts = await txt_fn(f"_dmarc.{domain}")
    dmarc = parse_dmarc_record(dmarc_txts)

    dkim_found: list[str] = []
    for selector in active_selectors:
        dkim_txts = await txt_fn(f"{selector}._domainkey.{domain}")
        if _is_valid_dkim_txt(dkim_txts):
            dkim_found.append(selector)

    mx_records = await mx_fn(domain)
    mx_count = len(mx_records)

    rdap_summary: RDAPSummary | None = None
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
            rdap_summary = RDAPSummary(
                domain_age_days=rdap_info.domain_age_days,
                registered_at=rdap_info.registered_at,
                registrar=rdap_info.registrar,
            )

    spoofing_risk, recommendations = _compute_spoofing_risk_and_recommendations(
        spf, dmarc, dkim_found, rdap_summary
    )

    return (
        DomainAuthPostureData(
            domain=domain,
            spf=spf,
            dmarc=dmarc,
            dkim_found=dkim_found,
            mx_count=mx_count,
            rdap=rdap_summary,
            spoofing_risk=spoofing_risk,  # type: ignore[arg-type]
            recommendations=recommendations,
        ),
        warnings,
    )
