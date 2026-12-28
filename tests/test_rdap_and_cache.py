"""Unit tests for RDAP streaming/PSL/caching/fallback and Redis circuit breaker."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.cache.redis_client import RedisCacheClient
from app.services.rdap import fetch_rdap_info, parse_rdap_payload
from tests.conftest import InMemoryCache


def test_parse_rdap_payload_extracts_age_and_registrar() -> None:
    payload = {
        "events": [
            {"eventAction": "last changed", "eventDate": "2026-01-10T00:00:00Z"},
            {"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "1234",
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Cloudflare, Inc."],
                    ],
                ],
            }
        ],
    }
    now = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)
    info = parse_rdap_payload(payload, now=now)
    assert info.domain_age_days == 26
    assert info.registered_at == "2026-12-01T00:00:00+00:00"
    assert info.registrar == "Cloudflare, Inc."


async def test_fetch_rdap_uses_registrable_domain_and_caches() -> None:
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        return httpx.Response(
            200,
            json={
                "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                "entities": [{"roles": ["registrar"], "handle": "REG-42"}],
            },
        )

    cache = InMemoryCache()
    now = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        first = await fetch_rdap_info("mail.example.co.uk", cache=cache, http_client=client, now=now)
        second = await fetch_rdap_info("sub.example.co.uk", cache=cache, http_client=client, now=now)

    # Both subdomains collapse to example.co.uk via PSL and share 1 RDAP call (R11e)
    assert requested_paths == ["/domain/example.co.uk"]
    assert first.data is not None and second.data is not None
    assert first.data.registrar == "REG-42"
    assert first.degraded is False
    assert first.warnings == []


async def test_fetch_rdap_warns_when_registration_date_missing_and_caps_oversized_body() -> None:
    def missing_date(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"entities": [{"roles": ["registrar"], "handle": "R1"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(missing_date)) as client:
        res = await fetch_rdap_info("nodate.example", http_client=client)
    assert res.data is not None and res.data.domain_age_days is None
    assert res.degraded is False
    assert any("registration date" in w.lower() for w in res.warnings)

    def giant_body(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"pad":"' + (b"x" * 20_000) + b'"}')

    async with httpx.AsyncClient(transport=httpx.MockTransport(giant_body)) as client:
        res2 = await fetch_rdap_info("giant.example", http_client=client, max_response_bytes=4096)
    assert res2.data is None
    assert res2.degraded is True
    assert res2.warnings


async def test_fetch_rdap_caches_429_with_retry_after_and_caches_404() -> None:
    calls = 0

    def rate_limited(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"Retry-After": "90"})

    cache = InMemoryCache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(rate_limited)) as client:
        first = await fetch_rdap_info("rl.example", cache=cache, http_client=client)
        second = await fetch_rdap_info("rl.example", cache=cache, http_client=client)

    assert calls == 1  # Second call hit short negative cache (R11b)
    assert first.data is None and first.degraded is True
    assert second.data is None and second.degraded is True
    key = cache.make_key("rdap", "rl.example")
    assert cache.store[key][1] == 90

    not_found_calls = 0

    def not_found(_: httpx.Request) -> httpx.Response:
        nonlocal not_found_calls
        not_found_calls += 1
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(not_found)) as client:
        nf1 = await fetch_rdap_info("missing.example", cache=cache, http_client=client)
        nf2 = await fetch_rdap_info("missing.example", cache=cache, http_client=client)

    assert not_found_calls == 1
    assert nf1.data is None and nf1.degraded is False and nf2.degraded is False


async def test_redis_circuit_breaker_skips_io_while_open_and_recovers() -> None:
    now = [100.0]

    class FlakyBackend:
        def __init__(self) -> None:
            self.calls = 0
            self.should_fail = True

        async def get(self, _key: str):
            self.calls += 1
            if self.should_fail:
                raise ConnectionError("redis down")
            return '{"ok":true}'

        async def setex(self, _key: str, _ttl: int, _val: str):
            self.calls += 1
            if self.should_fail:
                raise ConnectionError("redis down")
            return True

        async def ping(self):
            self.calls += 1
            if self.should_fail:
                raise ConnectionError("redis down")
            return True

    backend = FlakyBackend()
    client = RedisCacheClient(
        "redis://localhost:6379/0",
        breaker_open_seconds=30.0,
        clock=lambda: now[0],
    )
    client._client = backend

    # First call fails -> trips breaker
    assert await client.get_json("k") is None
    assert client.breaker_open is True
    assert backend.calls == 1

    # While open, get/set/health do ZERO Redis I/O (R6)
    assert await client.get_json("k") is None
    assert await client.set_json("k", {"a": 1}, 60) is False
    assert await client.health_status() == "degraded"
    assert backend.calls == 1

    # After 30s breaker closes and resumes normal operations
    now[0] = 131.0
    backend.should_fail = False
    assert client.breaker_open is False
    assert await client.health_status() == "connected"
    assert await client.get_json("k") == {"ok": True}
    assert backend.calls == 3
