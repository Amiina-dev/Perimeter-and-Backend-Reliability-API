"""Unit tests for email risk: syntax/SMTPUTF8, alias normalization, typo guards, MX timeout, RDAP."""

from __future__ import annotations

import pytest

from app.services.dns_client import dns_error, dns_found, dns_nx
from app.services.email_risk import evaluate_email_risk
from app.services.rdap import RDAPInfo
from app.services.result import ServiceResult
from tests.conftest import InMemoryCache


async def test_invalid_email_syntax_short_circuits() -> None:
    res = await evaluate_email_risk("not-an-email@", include_rdap=True)
    assert res.data.valid_syntax is False
    assert res.data.normalized_email is None
    assert res.data.risk_score == 100
    assert res.data.signals == ["invalid_syntax"]


async def test_smtputf8_unicode_local_part_accepted_with_moderate_risk() -> None:
    async def mx_resolver(_: str):
        return dns_found(["mx.example.com"])

    async def rdap_fetcher(_: str):
        return ServiceResult(data=RDAPInfo(domain_age_days=2000, registered_at="2020-01-01T00:00:00+00:00", registrar="ICANN"))

    res = await evaluate_email_risk(
        "用户@example.com",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert res.data.valid_syntax is True
    assert "smtputf8_required" in res.data.signals
    assert res.data.risk_score == 15


async def test_gmail_alias_and_dot_normalization() -> None:
    async def mx_resolver(_: str) -> list[str]:
        return ["gmail-smtp-in.l.google.com"]

    async def rdap_fetcher(_: str):
        return ServiceResult(data=RDAPInfo(domain_age_days=7000, registered_at="1995-08-13T04:00:00+00:00", registrar="MarkMonitor"))

    res = await evaluate_email_risk(
        "Jane.Doe+newsletter@googlemail.com",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert res.data.normalized_email == "janedoe@gmail.com"
    assert res.data.has_alias_tag is True
    assert res.data.free_provider is True
    assert res.data.has_mx is True


async def test_corporate_domain_preserves_plus_tag_and_flags_role() -> None:
    async def mx_resolver(_: str) -> list[str]:
        return ["mail.acme.io"]

    async def rdap_fetcher(_: str):
        return ServiceResult(data=RDAPInfo(domain_age_days=2000, registered_at="2020-01-01T00:00:00+00:00", registrar="Cloudflare"))

    res = await evaluate_email_risk(
        "Billing+invoices@acme.io",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    # Corporate domains do NOT strip +tag from normalized_email (R5), but still detect alias & role
    assert res.data.normalized_email == "billing+invoices@acme.io"
    assert res.data.has_alias_tag is True
    assert res.data.role_account is True

    # Outlook IS in SUBADDRESS_PLUS_DOMAINS, so +tag IS stripped
    outlook = await evaluate_email_risk(
        "alice.smith+work@outlook.com",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert outlook.data.normalized_email == "alice.smith@outlook.com"
    assert outlook.data.has_alias_tag is True


@pytest.mark.parametrize("domain", ["aon.com", "email.com", "line.com", "mail.co", "msm.com"])
async def test_real_nearby_domains_never_get_false_typo_penalty(domain: str) -> None:
    async def mx_resolver(_: str):
        return dns_found([f"mx.{domain}"])

    async def rdap_fetcher(_: str):
        return ServiceResult(data=RDAPInfo(domain_age_days=5000, registered_at="2010-01-01T00:00:00+00:00", registrar="CSC"))

    res = await evaluate_email_risk(
        f"alice@{domain}",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert res.data.suggested_email is None
    assert "domain_typo_suspected" not in res.data.signals
    assert res.data.risk_score == 0


async def test_typo_suggestion_for_common_providers_without_mx() -> None:
    async def no_mx(_: str):
        return dns_nx()

    async def no_rdap(_: str):
        return ServiceResult(data=None, warnings=["RDAP record not found"])

    cases = [
        ("alex@gmial.com", "alex@gmail.com"),
        ("alex@outlok.com", "alex@outlook.com"),
        ("alex@hotmial.com", "alex@hotmail.com"),
        ("alex@protn.me", "alex@proton.me"),
        ("alex@yaho.com", "alex@yahoo.com"),
        ("alex@iclod.com", "alex@icloud.com"),
    ]
    for raw_email, expected_suggestion in cases:
        res = await evaluate_email_risk(raw_email, mx_resolver=no_mx, rdap_fetcher=no_rdap)
        assert res.data.suggested_email == expected_suggestion
        assert "domain_typo_suspected" in res.data.signals
        assert res.data.risk_score >= 60


async def test_mx_timeout_returns_none_degraded_and_is_not_cached() -> None:
    cache = InMemoryCache()
    calls = 0

    async def timeout_mx(_: str):
        nonlocal calls
        calls += 1
        return dns_error("timeout")

    res = await evaluate_email_risk(
        "alice@acme.io",
        include_rdap=False,
        cache=cache,
        mx_resolver=timeout_mx,
    )
    assert res.data.has_mx is None
    assert res.degraded is True
    assert "no_mx_records" not in res.data.signals
    assert res.data.risk_score == 0
    assert any("MX" in w for w in res.warnings)
    assert cache.store == {}  # Transient timeout must NEVER be cached (C6)

    await evaluate_email_risk("alice@acme.io", include_rdap=False, cache=cache, mx_resolver=timeout_mx)
    assert calls == 2


async def test_disposable_and_newly_registered_domain_scores_high() -> None:
    cache = InMemoryCache()
    mx_calls = 0

    async def mx_resolver(_: str) -> list[str]:
        nonlocal mx_calls
        mx_calls += 1
        return ["mx.mailinator.com"]

    async def young_rdap(_: str):
        return ServiceResult(data=RDAPInfo(domain_age_days=12, registered_at="2026-12-15T00:00:00+00:00", registrar="Namecheap"))

    res = await evaluate_email_risk(
        "burner@sub.mailinator.com",
        cache=cache,
        mx_resolver=mx_resolver,
        rdap_fetcher=young_rdap,
    )
    assert res.data.disposable is True
    assert res.data.domain_age_days == 12
    assert "disposable_domain" in res.data.signals
    assert "newly_registered_domain_lt_30d" in res.data.signals
    assert res.data.risk_score >= 90

    await evaluate_email_risk(
        "other@sub.mailinator.com",
        cache=cache,
        mx_resolver=mx_resolver,
        rdap_fetcher=young_rdap,
    )
    assert mx_calls == 1
