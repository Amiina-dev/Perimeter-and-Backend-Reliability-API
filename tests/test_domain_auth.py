"""Unit tests for domain auth posture: SPF (10-lookup, all-stop, void, macro, redirect), DMARC, DKIM, RDAP."""

from __future__ import annotations

import pytest

from app.services.dns_auth import evaluate_domain_auth_posture
from app.services.dns_client import dns_error, dns_found, dns_nx
from app.services.domain_utils import normalize_domain
from app.services.rdap import RDAPInfo
from app.services.result import ServiceResult


def test_normalize_domain_handles_urls_ports_and_punycode() -> None:
    assert normalize_domain("HTTPS://Example.COM:8443/path?x=1") == "example.com"
    assert normalize_domain("münchen.de.") == "xn--mnchen-3ya.de"
    with pytest.raises(ValueError):
        normalize_domain("localhost")


async def test_spf_nested_includes_exceeds_10_lookup_limit() -> None:
    txt_records = {
        "acme.example": [
            "v=spf1 ip4:203.0.113.10 a mx include:inc1.example include:inc2.example ~all"
        ],
        "inc1.example": ["v=spf1 a mx exists:%{i}.check.example include:inc3.example -all"],
        "inc3.example": ["v=spf1 a ptr ip6:2001:db8::/32 -all"],
        "inc2.example": ["v=spf1 mx -all"],
        "_dmarc.acme.example": [
            "v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@acme.example; ruf=mailto:forensic@acme.example"
        ],
        "google._domainkey.acme.example": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        "selector1._domainkey.acme.example": ["v=DKIM1; k=rsa; p="],
    }

    async def txt_resolver(name: str) -> list[str]:
        return txt_records.get(name, [])

    async def mx_resolver(_: str) -> list[str]:
        return ["mx1.acme.example", "mx2.acme.example"]

    async def rdap_fetcher(_: str):
        return ServiceResult(
            data=RDAPInfo(domain_age_days=900, registered_at="2024-07-01T00:00:00+00:00", registrar="Cloudflare")
        )

    res = await evaluate_domain_auth_posture(
        "https://ACME.EXAMPLE/login",
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    data = res.data

    assert data.domain == "acme.example"
    assert data.spf.dns_lookup_count == 11
    assert data.spf.exceeds_limit is True
    assert data.spf.permerror_risk is True
    assert "spf_dns_lookup_limit_exceeded" in data.spf.permerror_reasons
    assert data.dmarc.valid is True
    assert data.dmarc.p == "quarantine"
    assert data.dkim_found == ["google"]
    assert data.mx_count == 2
    assert data.spoofing_risk == "high"


async def test_spf_all_stop_void_lookups_macros_and_multiple_records() -> None:
    queried: list[str] = []
    txt_records = {
        "edge.example": [
            "v=spf1 include:missing1.example include:missing2.example include:missing3.example include:%{i}.macro.example -all include:never.example",
            "v=spf1 -all",  # Multiple SPF records (permerror)
        ],
        "_dmarc.edge.example": ["v=DMARC1; p=reject; rua=mailto:sec@edge.example"],
    }

    async def txt_resolver(name: str):
        queried.append(name)
        recs = txt_records.get(name)
        return dns_found(recs) if recs else dns_nx()

    async def mx_resolver(_: str):
        return dns_found(["mx.edge.example"])

    res = await evaluate_domain_auth_posture(
        "edge.example",
        include_rdap=False,
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
    )
    # Mechanisms after -all must NOT be evaluated; macro must NOT be looked up literally (R10)
    assert "never.example" not in queried
    assert "%{i}.macro.example" not in queried
    assert "multiple_spf_records" in res.data.spf.permerror_reasons
    # First sorted record is "v=spf1 -all" (deterministic sorting of multiple records)
    assert res.data.spf.record == "v=spf1 -all"

    # Now test single record with void lookups + macro + post-all term
    queried.clear()
    txt_records["edge.example"] = [txt_records["edge.example"][0]]
    res2 = await evaluate_domain_auth_posture(
        "edge.example",
        include_rdap=False,
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
    )
    assert "never.example" not in queried
    assert "%{i}.macro.example" not in queried
    assert res2.data.spf.dns_lookup_count == 4
    assert res2.data.spf.void_lookup_count == 3
    assert "spf_void_lookup_limit_exceeded" in res2.data.spf.permerror_reasons
    assert any("spf_macro_not_evaluated" in w for w in res2.warnings)


async def test_spf_cycle_protection_and_redirect_policy_propagation() -> None:
    txt_records = {
        "loop.example": ["v=spf1 include:a.example -all"],
        "a.example": ["v=spf1 include:b.example -all"],
        "b.example": ["v=spf1 include:loop.example -all"],
        "_dmarc.loop.example": ["v=DMARC1; p=reject; rua=mailto:sec@loop.example"],
        "default._domainkey.loop.example": ["v=DKIM1; p=ABC123KEY"],
    }

    async def txt_resolver(name: str) -> list[str]:
        return txt_records.get(name, [])

    async def mx_resolver(_: str) -> list[str]:
        return ["mx.loop.example"]

    res = await evaluate_domain_auth_posture(
        "loop.example",
        include_rdap=False,
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
    )
    assert res.data.spf.dns_lookup_count == 3
    assert any(r.startswith("spf_include_cycle:") for r in res.data.spf.permerror_reasons)

    # Redirect target's -all propagates to root policy (R10)
    redirect_txts = {
        "fortress.example": ["v=spf1 redirect=_spf.fortress.example"],
        "_spf.fortress.example": ["v=spf1 ip4:198.51.100.0/24 -all"],
        "_dmarc.fortress.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@fortress.example"],
        "google._domainkey.fortress.example": ["v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN"],
    }
    res2 = await evaluate_domain_auth_posture(
        "fortress.example",
        include_rdap=False,
        txt_resolver=lambda n: _async_get(redirect_txts, n),
        mx_resolver=mx_resolver,
    )
    assert res2.data.spf.all_tag == "-all"
    assert res2.data.spf.policy == "fail"
    assert res2.data.spoofing_risk == "low"


async def test_dmarc_missing_p_multiple_records_and_parent_domain_inheritance() -> None:
    # 1. DMARC without p= must be invalid & high risk, NEVER low (R2)
    txts_no_p = {
        "bad.example": ["v=spf1 -all"],
        "_dmarc.bad.example": ["v=DMARC1; rua=mailto:dmarc@bad.example"],
        "google._domainkey.bad.example": ["v=DKIM1; p=KEY"],
    }
    res = await evaluate_domain_auth_posture(
        "bad.example",
        include_rdap=False,
        txt_resolver=lambda n: _async_get(txts_no_p, n),
        mx_resolver=lambda _: _async_list(["mx.bad.example"]),
    )
    assert res.data.dmarc.present is True
    assert res.data.dmarc.valid is False
    assert "missing_or_invalid_dmarc_policy" in res.data.dmarc.errors
    assert res.data.spoofing_risk == "high"

    # 2. Multiple DMARC records -> invalid & high risk (R3)
    txts_multi = {
        "dup.example": ["v=spf1 -all"],
        "_dmarc.dup.example": ["v=DMARC1; p=reject", "v=DMARC1; p=none"],
        "google._domainkey.dup.example": ["v=DKIM1; p=KEY"],
    }
    res_multi = await evaluate_domain_auth_posture(
        "dup.example",
        include_rdap=False,
        txt_resolver=lambda n: _async_get(txts_multi, n),
        mx_resolver=lambda _: _async_list(["mx.dup.example"]),
    )
    assert res_multi.data.dmarc.valid is False
    assert "multiple_dmarc_records" in res_multi.data.dmarc.errors
    assert res_multi.data.spoofing_risk == "high"

    # 3. Subdomain inherits org-domain _dmarc via PSL (mail.example.co.uk -> example.co.uk) (R3)
    txts_sub = {
        "mail.example.co.uk": ["v=spf1 -all"],
        "_dmarc.example.co.uk": ["v=DMARC1; p=none; sp=reject; rua=mailto:sec@example.co.uk"],
        "google._domainkey.mail.example.co.uk": ["v=DKIM1; p=KEY"],
    }
    res_sub = await evaluate_domain_auth_posture(
        "mail.example.co.uk",
        include_rdap=False,
        txt_resolver=lambda n: _async_get(txts_sub, n),
        mx_resolver=lambda _: _async_list(["mx.example.co.uk"]),
    )
    assert res_sub.data.dmarc.present is True
    assert res_sub.data.dmarc.valid is True
    assert res_sub.data.dmarc.inherited_from == "example.co.uk"
    assert res_sub.data.spoofing_risk == "low"  # sp=reject applies to subdomain!


async def test_domain_auth_dns_timeout_sets_degraded_and_mx_none() -> None:
    async def err_txt(_: str):
        return dns_error("timeout")

    async def err_mx(_: str):
        return dns_error("timeout")

    res = await evaluate_domain_auth_posture(
        "münchen.de",
        include_rdap=False,
        txt_resolver=err_txt,
        mx_resolver=err_mx,
    )
    assert res.data.domain == "xn--mnchen-3ya.de"
    assert res.degraded is True
    assert res.data.mx_count is None
    assert len(res.warnings) >= 2


async def _async_get(table: dict[str, list[str]], key: str) -> list[str]:
    return table.get(key, [])


async def _async_list(items: list[str]) -> list[str]:
    return items
