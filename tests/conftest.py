"""Shared pytest fixtures and deterministic in-memory cache/DNS doubles."""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.main import create_app
from app.services.dns_client import DNSResult, dns_found, dns_nx


class InMemoryCache(RedisCacheClient):
    """Deterministic in-memory RedisCacheClient double for unit and API tests."""

    def __init__(self, *, healthy: bool = True) -> None:
        super().__init__(redis_url="redis://fake:6379/0")
        self.store: dict[str, tuple[str, int]] = {}
        self.healthy = healthy

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def health_status(self) -> str:
        return "connected" if self.healthy else "degraded"

    async def get_json(self, key: str) -> Any | None:
        if not self.healthy:
            return None
        entry = self.store.get(key)
        if entry is None:
            return None
        return json.loads(entry[0])

    async def set_json(self, key: str, value: Any, ttl_seconds: int) -> bool:
        if not self.healthy or ttl_seconds <= 0:
            return False
        self.store[key] = (json.dumps(value), ttl_seconds)
        return True


class FakeDNSClient:
    """Deterministic three-state DNSClient double."""

    def __init__(
        self,
        *,
        a_records: dict[str, list[str] | DNSResult] | None = None,
        mx_records: dict[str, list[str] | DNSResult] | None = None,
        txt_records: dict[str, list[str] | DNSResult] | None = None,
    ) -> None:
        self._a = a_records or {}
        self._mx = mx_records or {}
        self._txt = txt_records or {}

    @staticmethod
    def _coerce(table: dict[str, list[str] | DNSResult], name: str) -> DNSResult:
        val = table.get(name)
        if val is None:
            return dns_nx()
        if isinstance(val, DNSResult):
            return val
        return dns_found(val) if val else dns_nx()

    async def a_aaaa(self, name: str) -> DNSResult:
        return self._coerce(self._a, name)

    async def mx(self, name: str) -> DNSResult:
        return self._coerce(self._mx, name)

    async def txt(self, name: str) -> DNSResult:
        return self._coerce(self._txt, name)


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        app_env="production",
        rapidapi_proxy_secret="super-secret-gateway-token",
        allow_dev_bypass=False,
        enable_docs=False,
        redis_url=None,
    )


@pytest.fixture
def memory_cache() -> InMemoryCache:
    return InMemoryCache()


@pytest.fixture
def strict_app(test_settings: Settings, memory_cache: InMemoryCache):
    return create_app(
        settings=test_settings,
        cache_client=memory_cache,
        dns_client=FakeDNSClient(a_records={"example.com": ["93.184.216.34"]}),
        configure_app_logging=False,
    )
