"""Unit tests for domain authentication posture: SPF 10-lookup counter, cycle protection, DMARC, DKIM, RDAP."""

from __future__ import annotations

import pytest

from app.services.dns_auth import evaluate_domain_auth_posture, normalize_domain
from app.services.rdap import RDAPInfo


def test_normalize_domain_handles_urls_ports_and_punycode() -> None:
    assert normalize_domain("HTTPS://Example.COM:8443/path?x=1") == "example.com"
    assert normalize_domain("münchen.de.") == "xn--mnchen-3ya.de"
    with pytest.raises(ValueError):
        normalize_domain("localhost")


async def test_spf_nested_includes_exceeds_10_lookup_limit() -> None:
    # Root has 4 lookups: a (1), mx (2), include:inc1 (3), include:inc2 (4)
    # inc1 adds 4 lookups: a (5), mx (6), exists:x.test (7), include:inc3 (8)
    # inc3 adds 2 lookups: a (9), ptr (10)
    # inc2 adds 1 lookup: mx (11) -> exceeds 10!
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
        "selector1._domainkey.acme.example": ["v=DKIM1; k=rsa; p="],  # Revoked key must not count as active
    }

    async def txt_resolver(name: str) -> list[str]:
        return txt_records.get(name, [])

    async def mx_resolver(_: str) -> list[str]:
        return ["mx1.acme.example", "mx2.acme.example"]

    async def rdap_fetcher(_: str):
        return RDAPInfo(domain_age_days=900, registered_at="2024-07-01T00:00:00+00:00", registrar="Cloudflare"), []

    data, warnings = await evaluate_domain_auth_posture(
        "https://ACME.EXAMPLE/login",
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )

    assert data.domain == "acme.example"
    assert data.spf.present is True
    assert data.spf.all_tag == "~all"
    assert data.spf.policy == "softfail"
    assert data.spf.dns_lookup_count == 11
    assert data.spf.exceeds_limit is True
    assert data.spf.permerror_risk is True
    assert "spf_dns_lookup_limit_exceeded" in data.spf.permerror_reasons

    assert data.dmarc.present is True
    assert data.dmarc.p == "quarantine"
    assert data.dmarc.sp == "reject"
    assert data.dmarc.pct == 100
    assert data.dmarc.has_rua is True
    assert data.dmarc.has_ruf is True

    assert data.dkim_found == ["google"]
    assert data.mx_count == 2
    assert data.rdap is not None
    assert data.rdap.registrar == "Cloudflare"
    assert data.spoofing_risk == "high"  # SPF permerror without DMARC reject
    assert warnings == []


async def test_spf_cycle_protection_and_redirect_handling() -> None:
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

    data, _ = await evaluate_domain_auth_posture(
        "loop.example",
        include_rdap=False,
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
    )

    assert data.spf.present is True
    assert data.spf.dns_lookup_count == 3
    assert data.spf.exceeds_limit is False
    assert data.spf.permerror_risk is True
    assert any(r.startswith("spf_include_cycle:") for r in data.spf.permerror_reasons)


async def test_strong_posture_returns_low_spoofing_risk() -> None:
    txt_records = {
        "fortress.example": ["v=spf1 redirect=_spf.fortress.example"],
        "_spf.fortress.example": ["v=spf1 ip4:198.51.100.0/24 -all"],
        "_dmarc.fortress.example": ["v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:dmarc@fortress.example"],
        "google._domainkey.fortress.example": ["v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN"],
    }

    async def txt_resolver(name: str) -> list[str]:
        return txt_records.get(name, [])

    async def mx_resolver(_: str) -> list[str]:
        return ["aspmx.l.google.com"]

    data, _ = await evaluate_domain_auth_posture(
        "fortress.example",
        include_rdap=False,
        txt_resolver=txt_resolver,
        mx_resolver=mx_resolver,
    )

    assert data.spf.dns_lookup_count == 1
    assert data.spf.exceeds_limit is False
    assert data.spf.permerror_risk is False
    assert data.dmarc.p == "reject"
    assert data.dkim_found == ["google"]
    assert data.spoofing_risk == "low"
