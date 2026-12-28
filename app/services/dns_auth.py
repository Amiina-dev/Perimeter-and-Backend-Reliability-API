"""Domain authentication posture service: SPF (RFC 7208), DMARC (RFC 7489), DKIM, MX, and RDAP.

Key correctness & reliability properties:
- Runs SPF, DMARC, DKIM selectors, MX, and RDAP concurrently under an overall deadline (R9, C4).
- Three-state DNS lookups surface transient errors via ``degraded=True`` + warnings instead of
  caching false "missing record" results (C6).
- SPF stops walking after ``all``, tracks void lookups (>2 permerror), handles macro targets
  without literal DNS lookup, sorts multiple SPF records deterministically, and propagates
  ``redirect=`` target policies (R10).
- DMARC validates ``p`` in ``{none, quarantine, reject}``, flags multiple DMARC records, and
  falls back to ``_dmarc.<registrable_domain>`` with ``inherited_from`` (R2, R3).
"""

from __future__ import annotations

import asyncio
import re
from typing import Awaitable, Callable

import httpx

from app.cache.redis_client import RedisCacheClient
from app.schemas.domain import (
    DEFAULT_DKIM_SELECTORS,
    DMARCPosture,
    DomainAuthPostureData,
    RDAPSummary,
    SPFPosture,
)
from app.services.dns_client import (
    DNSClient,
    DNSClientProtocol,
    DNSResult,
    build_default_resolver,
    dns_found,
    dns_nx,
)
from app.services.domain_utils import normalize_domain, registrable_domain
from app.services.rdap import RDAPInfo, fetch_rdap_info
from app.services.result import ServiceResult

TXTResolverFn = Callable[[str], Awaitable[list[str] | DNSResult]]
MXResolverFn = Callable[[str], Awaitable[list[str] | DNSResult]]
RDAPFetcherFn = Callable[[str], Awaitable[ServiceResult[RDAPInfo | None] | tuple[RDAPInfo | None, list[str]]]]

SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
DMARC_PREFIX_RE = re.compile(r"^v=DMARC1(?:\s*;|\s|$)", re.IGNORECASE)
SPF_MACRO_RE = re.compile(r"%\{[^}]+\}|%%|%_|-")

VALID_DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})

ALL_POLICY_MAP = {
    "-all": "fail",
    "~all": "softfail",
    "?all": "neutral",
    "+all": "pass",
    "all": "pass",
}


def _extract_spf_records(txt_records: list[str] | tuple[str, ...]) -> list[str]:
    return sorted(rec.strip() for rec in txt_records if SPF_PREFIX_RE.match(rec.strip()))


async def _resolve_txt(
    name: str,
    *,
    dns_client: DNSClientProtocol | None,
    txt_resolver: TXTResolverFn | None,
    dns_timeout_seconds: float,
) -> DNSResult:
    if txt_resolver is not None:
        raw = await txt_resolver(name)
        if isinstance(raw, DNSResult):
            return raw
        return dns_found(raw) if raw else dns_nx()
    if dns_client is not None:
        return await dns_client.txt(name)
    client = DNSClient(
        resolver=build_default_resolver(dns_timeout_seconds),
        timeout_seconds=dns_timeout_seconds,
    )
    return await client.txt(name)


async def _resolve_mx(
    name: str,
    *,
    dns_client: DNSClientProtocol | None,
    mx_resolver: MXResolverFn | None,
    dns_timeout_seconds: float,
) -> DNSResult:
    if mx_resolver is not None:
        raw = await mx_resolver(name)
        if isinstance(raw, DNSResult):
            return raw
        return dns_found(raw) if raw else dns_nx()
    if dns_client is not None:
        return await dns_client.mx(name)
    client = DNSClient(
        resolver=build_default_resolver(dns_timeout_seconds),
        timeout_seconds=dns_timeout_seconds,
    )
    return await client.mx(name)


def _has_spf_macro(target: str) -> bool:
    return "%{" in target or "%%" in target or "%_" in target or "%-" in target


async def evaluate_spf(
    domain: str,
    *,
    txt_fn: Callable[[str], Awaitable[DNSResult]],
    max_recursion_depth: int = 10,
    max_dns_lookups: int = 20,
    max_void_lookups: int = 2,
) -> tuple[SPFPosture, list[str], bool]:
    """Recursively evaluate SPF record and count RFC 7208 DNS-querying & void lookups."""
    warnings: list[str] = []
    degraded = False

    root_res = await txt_fn(domain)
    if root_res.is_error:
        warnings.append(f"SPF TXT lookup failed transiently ({root_res.error}).")
        return SPFPosture(present=False), warnings, True

    root_spfs = _extract_spf_records(root_res.records)
    if not root_spfs:
        return SPFPosture(present=False), warnings, False

    permerror_reasons: list[str] = []
    if len(root_spfs) > 1:
        permerror_reasons.append("multiple_spf_records")

    root_record = root_spfs[0]
    root_tokens = root_record.split()[1:]
    mechanisms = list(root_tokens)

    effective_all_tag: str | None = None
    lookup_count = 0
    void_lookup_count = 0
    cap_reached = False

    async def _walk(
        current_domain: str,
        record: str,
        stack: set[str],
        depth: int,
        *,
        is_redirect_chain: bool,
    ) -> None:
        nonlocal lookup_count, void_lookup_count, cap_reached, effective_all_tag, degraded

        if depth > max_recursion_depth:
            permerror_reasons.append("spf_max_recursion_depth_exceeded")
            return

        tokens = record.split()[1:]
        has_all_at_level = False
        redirect_target: str | None = None

        for raw_token in tokens:
            if lookup_count >= max_dns_lookups:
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

            # RFC 7208 §5.1: 'all' always matches; mechanisms after 'all' are ignored
            if lower in ALL_POLICY_MAP:
                has_all_at_level = True
                if is_redirect_chain and effective_all_tag is None:
                    effective_all_tag = lower
                break

            mech = lower[1:] if lower[0] in {"+", "-", "~", "?"} else lower

            if mech.startswith("include:"):
                target = mech[len("include:"):].strip().rstrip(".")
                lookup_count += 1
                if not target:
                    permerror_reasons.append("spf_empty_include")
                    continue
                if _has_spf_macro(target):
                    warnings.append(f"spf_macro_not_evaluated:{target}")
                    continue
                if target in stack:
                    permerror_reasons.append(f"spf_include_cycle:{target}")
                    continue
                if lookup_count >= max_dns_lookups:
                    cap_reached = True
                    return
                sub_res = await txt_fn(target)
                if sub_res.is_error:
                    degraded = True
                    warnings.append(f"SPF include lookup timed out for '{target}' ({sub_res.error}).")
                    continue
                sub_spfs = _extract_spf_records(sub_res.records)
                if not sub_spfs:
                    void_lookup_count += 1
                    permerror_reasons.append(f"spf_include_missing:{target}")
                    continue
                if len(sub_spfs) > 1:
                    permerror_reasons.append(f"spf_include_multiple_records:{target}")
                await _walk(target, sub_spfs[0], stack | {target}, depth + 1, is_redirect_chain=False)

            elif mech == "a" or mech.startswith(("a:", "a/")):
                lookup_count += 1
            elif mech == "mx" or mech.startswith(("mx:", "mx/")):
                lookup_count += 1
            elif mech == "ptr" or mech.startswith("ptr:"):
                lookup_count += 1
            elif mech.startswith("exists:"):
                lookup_count += 1
            elif mech.startswith(("ip4:", "ip6:")):
                continue

        # RFC 7208 §6.1: redirect= applies only if no 'all' mechanism was present at this level
        if redirect_target and not has_all_at_level and not cap_reached:
            lookup_count += 1
            if _has_spf_macro(redirect_target):
                warnings.append(f"spf_macro_not_evaluated:{redirect_target}")
                return
            if redirect_target in stack:
                permerror_reasons.append(f"spf_redirect_cycle:{redirect_target}")
                return
            if lookup_count >= max_dns_lookups:
                cap_reached = True
                return
            sub_res = await txt_fn(redirect_target)
            if sub_res.is_error:
                degraded = True
                warnings.append(f"SPF redirect lookup timed out for '{redirect_target}' ({sub_res.error}).")
                return
            sub_spfs = _extract_spf_records(sub_res.records)
            if not sub_spfs:
                void_lookup_count += 1
                permerror_reasons.append(f"spf_redirect_missing:{redirect_target}")
                return
            if len(sub_spfs) > 1:
                permerror_reasons.append(f"spf_redirect_multiple_records:{redirect_target}")
            await _walk(
                redirect_target,
                sub_spfs[0],
                stack | {redirect_target},
                depth + 1,
                is_redirect_chain=is_redirect_chain,
            )

    await _walk(domain, root_record, {domain}, 0, is_redirect_chain=True)

    if cap_reached:
        permerror_reasons.append("spf_lookup_evaluation_cap_reached")

    exceeds_limit = lookup_count > 10
    if exceeds_limit:
        permerror_reasons.append("spf_dns_lookup_limit_exceeded")

    if void_lookup_count > max_void_lookups:
        permerror_reasons.append("spf_void_lookup_limit_exceeded")

    deduped_permerrors = list(dict.fromkeys(permerror_reasons))
    policy = ALL_POLICY_MAP.get(effective_all_tag, "none") if effective_all_tag else "none"

    return (
        SPFPosture(
            present=True,
            record=root_record,
            policy=policy,
            all_tag=effective_all_tag,
            dns_lookup_count=lookup_count,
            void_lookup_count=void_lookup_count,
            exceeds_limit=exceeds_limit,
            permerror_risk=len(deduped_permerrors) > 0,
            permerror_reasons=deduped_permerrors,
            mechanisms=mechanisms,
        ),
        warnings,
        degraded,
    )


def parse_dmarc_record(
    txt_records: list[str] | tuple[str, ...],
    *,
    inherited_from: str | None = None,
) -> DMARCPosture:
    """Parse _dmarc TXT records into structured DMARC posture with RFC 7489 validation (R2, R3)."""
    dmarc_records = sorted(rec.strip() for rec in txt_records if DMARC_PREFIX_RE.match(rec.strip()))
    if not dmarc_records:
        return DMARCPosture(present=False, valid=False, inherited_from=inherited_from)

    errors: list[str] = []
    if len(dmarc_records) > 1:
        errors.append("multiple_dmarc_records")

    record = dmarc_records[0]
    tags: dict[str, str] = {}
    for raw_part in record.split(";"):
        part = raw_part.strip()
        if not part or "=" not in part:
            continue
        key, _, val = part.partition("=")
        tags[key.strip().lower()] = val.strip()

    p_raw = tags.get("p", "").lower() or None
    sp_raw = tags.get("sp", "").lower() or None

    if p_raw not in VALID_DMARC_POLICIES:
        errors.append("missing_or_invalid_dmarc_policy")

    if sp_raw is not None and sp_raw not in VALID_DMARC_POLICIES:
        errors.append("invalid_dmarc_subdomain_policy")

    pct: int | None = None
    if "pct" in tags:
        try:
            pct_val = int(tags["pct"])
            if 0 <= pct_val <= 100:
                pct = pct_val
            else:
                errors.append("invalid_dmarc_pct")
        except ValueError:
            errors.append("invalid_dmarc_pct")

    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    valid = len(errors) == 0
    return DMARCPosture(
        present=True,
        valid=valid,
        errors=errors,
        inherited_from=inherited_from,
        record=record,
        p=p_raw,
        sp=sp_raw,
        pct=pct,
        adkim=tags.get("adkim", "").lower() or None,
        aspf=tags.get("aspf", "").lower() or None,
        has_rua=len(rua) > 0,
        has_ruf=len(ruf) > 0,
        rua=rua,
        ruf=ruf,
    )


def _is_valid_dkim_txt(txt_records: list[str] | tuple[str, ...]) -> bool:
    for rec in txt_records:
        lower = rec.lower()
        if "v=dkim1" in lower or "p=" in lower:
            match = re.search(r"(?:^|[;\s])p\s*=\s*([^;\s]*)", rec, re.IGNORECASE)
            if match is None or match.group(1).strip():
                return True
    return False


def _effective_dmarc_policy(dmarc: DMARCPosture) -> str | None:
    if not dmarc.present or not dmarc.valid:
        return None
    if dmarc.inherited_from is not None and dmarc.sp in VALID_DMARC_POLICIES:
        return dmarc.sp
    return dmarc.p if dmarc.p in VALID_DMARC_POLICIES else None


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

    effective_p = _effective_dmarc_policy(dmarc)

    if not dmarc.present:
        recommendations.append(
            "Publish a DMARC record at _dmarc.<domain> starting with p=quarantine or p=reject and aggregate reporting (rua=)."
        )
    elif not dmarc.valid:
        recommendations.append(
            f"Fix invalid DMARC record ({', '.join(dmarc.errors)}) so receivers enforce a valid p= policy."
        )
    else:
        if effective_p == "none":
            recommendations.append(
                "Upgrade DMARC policy from p=none (monitoring only) to p=quarantine or p=reject."
            )
        elif effective_p == "quarantine":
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

    if (not spf.present and not dmarc.present) or (
        spf.policy == "pass" and effective_p not in {"reject", "quarantine"}
    ):
        risk = "critical"
    elif (
        not dmarc.present
        or not dmarc.valid
        or effective_p == "none"
        or (spf.permerror_risk and effective_p != "reject")
        or not spf.present
    ):
        risk = "high"
    elif (
        effective_p == "quarantine"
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
    rdap_not_found_cache_seconds: int = 3600,
    rdap_rate_limit_cache_seconds: int = 60,
    dns_timeout_seconds: float = 2.5,
    rdap_deadline_seconds: float = 5.0,
    rdap_max_response_bytes: int = 262_144,
    rdap_base_url: str = "https://rdap.org/domain",
    deadline_seconds: float = 10.0,
    spf_max_recursion_depth: int = 10,
    spf_max_dns_lookups: int = 20,
    spf_max_void_lookups: int = 2,
    dkim_max_selectors: int = 10,
    user_agent: str = "PerimeterReliabilityAPI/1.1",
    dns_client: DNSClientProtocol | None = None,
    txt_resolver: TXTResolverFn | None = None,
    mx_resolver: MXResolverFn | None = None,
    rdap_fetcher: RDAPFetcherFn | None = None,
    rdap_http_client: httpx.AsyncClient | None = None,
) -> ServiceResult[DomainAuthPostureData]:
    """Evaluate SPF, DMARC (with org-domain fallback), DKIM, MX, and RDAP concurrently."""
    warnings: list[str] = []
    degraded = False
    domain = normalize_domain(domain_input)
    active_selectors = (selectors if selectors is not None else list(DEFAULT_DKIM_SELECTORS))[:dkim_max_selectors]

    async def txt_fn(name: str) -> DNSResult:
        return await _resolve_txt(
            name,
            dns_client=dns_client,
            txt_resolver=txt_resolver,
            dns_timeout_seconds=dns_timeout_seconds,
        )

    async def _eval_dmarc() -> tuple[DMARCPosture, list[str], bool]:
        w: list[str] = []
        d_res = await txt_fn(f"_dmarc.{domain}")
        if d_res.is_error:
            w.append(f"DMARC TXT lookup failed transiently ({d_res.error}).")
            return DMARCPosture(present=False, valid=False), w, True

        posture = parse_dmarc_record(d_res.records)
        if posture.present:
            return posture, w, False

        # RFC 7489 §6.6.3: fallback to organizational (registrable) domain
        org_domain = registrable_domain(domain)
        if org_domain != domain:
            parent_res = await txt_fn(f"_dmarc.{org_domain}")
            if parent_res.is_error:
                w.append(f"Parent DMARC TXT lookup failed transiently ({parent_res.error}).")
                return DMARCPosture(present=False, valid=False), w, True
            parent_posture = parse_dmarc_record(parent_res.records, inherited_from=org_domain)
            if parent_posture.present:
                return parent_posture, w, False
        return posture, w, False

    async def _eval_dkim_selector(selector: str) -> tuple[str | None, str | None, bool]:
        res = await txt_fn(f"{selector}._domainkey.{domain}")
        if res.is_error:
            return None, f"DKIM lookup for selector '{selector}' failed transiently ({res.error}).", True
        if _is_valid_dkim_txt(res.records):
            return selector, None, False
        return None, None, False

    async def _eval_mx() -> tuple[int | None, str | None, bool]:
        res = await _resolve_mx(
            domain,
            dns_client=dns_client,
            mx_resolver=mx_resolver,
            dns_timeout_seconds=dns_timeout_seconds,
        )
        if res.is_error:
            return None, f"MX lookup failed transiently ({res.error}).", True
        if res.null_mx:
            return 0, None, False
        return len(res.records), None, False

    async def _eval_rdap() -> ServiceResult[RDAPInfo | None]:
        if not include_rdap:
            return ServiceResult(data=None)
        if rdap_fetcher is not None:
            fetched = await rdap_fetcher(domain)
            if isinstance(fetched, ServiceResult):
                return fetched
            info, w = fetched
            return ServiceResult(data=info, warnings=w, degraded=False)
        return await fetch_rdap_info(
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

    spf = SPFPosture(present=False)
    dmarc = DMARCPosture(present=False, valid=False)
    dkim_found: list[str] = []
    mx_count: int | None = None
    rdap_summary: RDAPSummary | None = None

    try:
        async with asyncio.timeout(deadline_seconds):
            spf_task = evaluate_spf(
                domain,
                txt_fn=txt_fn,
                max_recursion_depth=spf_max_recursion_depth,
                max_dns_lookups=spf_max_dns_lookups,
                max_void_lookups=spf_max_void_lookups,
            )
            dmarc_task = _eval_dmarc()
            dkim_tasks = [_eval_dkim_selector(sel) for sel in active_selectors]
            mx_task = _eval_mx()
            rdap_task = _eval_rdap()

            (
                (spf, spf_warnings, spf_degraded),
                (dmarc, dmarc_warnings, dmarc_degraded),
                mx_result,
                rdap_res,
                *dkim_results,
            ) = await asyncio.gather(spf_task, dmarc_task, mx_task, rdap_task, *dkim_tasks)

            warnings.extend(spf_warnings)
            warnings.extend(dmarc_warnings)
            degraded = degraded or spf_degraded or dmarc_degraded

            mx_count, mx_warn, mx_degraded = mx_result
            if mx_warn:
                warnings.append(mx_warn)
            degraded = degraded or mx_degraded

            warnings.extend(rdap_res.warnings)
            degraded = degraded or rdap_res.degraded
            if rdap_res.data is not None:
                rdap_summary = RDAPSummary(
                    domain_age_days=rdap_res.data.domain_age_days,
                    registered_at=rdap_res.data.registered_at,
                    registrar=rdap_res.data.registrar,
                )

            for found_sel, dkim_warn, dkim_degraded in dkim_results:
                if found_sel is not None:
                    dkim_found.append(found_sel)
                if dkim_warn:
                    warnings.append(dkim_warn)
                degraded = degraded or dkim_degraded
    except TimeoutError:
        degraded = True
        warnings.append(f"Domain auth posture evaluation exceeded wall-clock deadline of {deadline_seconds}s.")

    spoofing_risk, recommendations = _compute_spoofing_risk_and_recommendations(
        spf, dmarc, dkim_found, rdap_summary
    )

    return ServiceResult(
        data=DomainAuthPostureData(
            domain=domain,
            spf=spf,
            dmarc=dmarc,
            dkim_found=dkim_found,
            mx_count=mx_count,
            rdap=rdap_summary,
            spoofing_risk=spoofing_risk,  # type: ignore[arg-type]
            recommendations=recommendations,
        ),
        warnings=warnings,
        degraded=degraded,
    )
