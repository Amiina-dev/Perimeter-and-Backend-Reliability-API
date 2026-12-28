"""Unit tests for email risk scoring: syntax, alias normalization, typos, disposable/role, MX, and RDAP."""

from __future__ import annotations

from app.services.email_risk import evaluate_email_risk
from app.services.rdap import RDAPInfo
from tests.conftest import InMemoryCache


async def test_invalid_email_syntax_short_circuits() -> None:
    result, warnings = await evaluate_email_risk("not-an-email@", include_rdap=True)
    assert result.valid_syntax is False
    assert result.normalized_email is None
    assert result.risk_score == 100
    assert result.signals == ["invalid_syntax"]
    assert warnings == []


async def test_gmail_alias_and_dot_normalization() -> None:
    async def mx_resolver(_: str) -> list[str]:
        return ["gmail-smtp-in.l.google.com"]

    async def rdap_fetcher(_: str):
        return RDAPInfo(domain_age_days=7000, registered_at="1995-08-13T04:00:00+00:00", registrar="MarkMonitor"), []

    result, _ = await evaluate_email_risk(
        "Jane.Doe+newsletter@googlemail.com",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert result.valid_syntax is True
    assert result.normalized_email == "janedoe@gmail.com"
    assert result.has_alias_tag is True
    assert result.free_provider is True
    assert result.disposable is False
    assert result.role_account is False
    assert result.has_mx is True
    assert result.suggested_email is None
    assert result.domain_age_days == 7000
    assert "alias_tag_present" in result.signals
    assert "free_provider" in result.signals


async def test_corporate_email_preserves_dots_and_flags_role_account() -> None:
    async def mx_resolver(_: str) -> list[str]:
        return ["mail.acme.io"]

    async def rdap_fetcher(_: str):
        return RDAPInfo(domain_age_days=2000, registered_at="2020-01-01T00:00:00+00:00", registrar="Cloudflare"), []

    result, _ = await evaluate_email_risk(
        "Billing+invoices@acme.io",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert result.normalized_email == "billing@acme.io"
    assert result.has_alias_tag is True
    assert result.role_account is True
    assert result.free_provider is False
    assert "role_account" in result.signals

    regular, _ = await evaluate_email_risk(
        "alice.smith+work@acme.io",
        mx_resolver=mx_resolver,
        rdap_fetcher=rdap_fetcher,
    )
    assert regular.normalized_email == "alice.smith@acme.io"
    assert regular.role_account is False


async def test_typo_suggestion_for_common_providers() -> None:
    async def no_mx(_: str) -> list[str]:
        return []

    async def no_rdap(_: str):
        return None, ["RDAP record not found"]

    cases = [
        ("alex@gmial.com", "alex@gmail.com"),
        ("alex@outlok.com", "alex@outlook.com"),
        ("alex@hotmial.com", "alex@hotmail.com"),
        ("alex@protn.me", "alex@proton.me"),
        ("alex@yaho.com", "alex@yahoo.com"),
        ("alex@iclod.com", "alex@icloud.com"),
    ]
    for raw_email, expected_suggestion in cases:
        result, _ = await evaluate_email_risk(
            raw_email,
            mx_resolver=no_mx,
            rdap_fetcher=no_rdap,
        )
        assert result.suggested_email == expected_suggestion
        assert "domain_typo_suspected" in result.signals


async def test_disposable_and_newly_registered_domain_scores_high() -> None:
    cache = InMemoryCache()
    mx_calls = 0

    async def mx_resolver(_: str) -> list[str]:
        nonlocal mx_calls
        mx_calls += 1
        return ["mx.mailinator.com"]

    async def young_rdap(_: str):
        return RDAPInfo(domain_age_days=12, registered_at="2026-12-15T00:00:00+00:00", registrar="Namecheap"), []

    result, _ = await evaluate_email_risk(
        "burner@sub.mailinator.com",
        cache=cache,
        mx_resolver=mx_resolver,
        rdap_fetcher=young_rdap,
    )
    assert result.disposable is True
    assert result.domain_age_days == 12
    assert "disposable_domain" in result.signals
    assert "newly_registered_domain_lt_30d" in result.signals
    assert result.risk_score >= 90

    # Second call should reuse cached MX lookup
    await evaluate_email_risk(
        "other@sub.mailinator.com",
        cache=cache,
        mx_resolver=mx_resolver,
        rdap_fetcher=young_rdap,
    )
    assert mx_calls == 1
