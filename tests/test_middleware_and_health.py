"""Tests for RapidAPI proxy secret middleware, ordering, hygiene limits, envelopes, caching, and /health."""

from __future__ import annotations

import uuid

import httpx
import pytest
from pydantic import ValidationError

from app.cache.cached_call import cached_call
from app.config import Settings
from app.main import create_app
from app.schemas.url import SSRFCheckData
from app.services.dns_client import dns_error
from app.services.result import ServiceResult
from tests.conftest import FakeDNSClient, InMemoryCache

SECRET = "super-secret-gateway-token"


async def test_health_redacted_unauthenticated_and_full_authenticated(strict_app) -> None:
    transport = httpx.ASGITransport(app=strict_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        unauth = await client.get("/health", headers={"X-Request-ID": "client-trace-1"})
        auth = await client.get("/health", headers={"X-RapidAPI-Proxy-Secret": SECRET})

    assert unauth.status_code == 200
    # Server always generates its own UUID4 request_id; client ID echoed in X-Client-Request-ID (P7)
    uuid.UUID(unauth.headers["x-request-id"])
    assert unauth.headers["x-request-id"] != "client-trace-1"
    assert unauth.headers["x-client-request-id"] == "client-trace-1"

    u_body = unauth.json()
    assert u_body["ok"] is True
    assert u_body["data"] == {"status": "ok", "redis": "connected"}
    assert "version" not in u_body["data"]
    assert "environment" not in u_body["data"]

    a_body = auth.json()
    assert a_body["data"]["service"] == "Perimeter & Reliability API"
    assert a_body["data"]["version"]
    assert a_body["data"]["environment"] == "production"


@pytest.mark.parametrize("method,path", [("GET", "/health/"), ("GET", "/HEALTH"), ("OPTIONS", "/v1/email/risk")])
async def test_non_public_paths_and_options_require_secret(strict_app, method: str, path: str) -> None:
    transport = httpx.ASGITransport(app=strict_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.request(method, path)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "MISSING_PROXY_SECRET"
    assert resp.json()["data"] is None


async def test_missing_wrong_and_non_ascii_proxy_secret(strict_app) -> None:
    transport = httpx.ASGITransport(app=strict_app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_missing = await client.post("/v1/url/ssrf-check", json={"url": "http://127.0.0.1"})
        r_wrong = await client.post(
            "/v1/url/ssrf-check",
            headers={"X-RapidAPI-Proxy-Secret": "wrong-secret"},
            json={"url": "http://127.0.0.1"},
        )
        r_non_ascii = await client.post(
            "/v1/url/ssrf-check",
            headers={"X-RapidAPI-Proxy-Secret": "s\xe9cret".encode("latin-1")},
            json={"url": "http://127.0.0.1"},
        )

    assert r_missing.status_code == 401
    assert r_wrong.status_code == 403
    assert r_non_ascii.status_code == 403
    assert r_non_ascii.json()["error"]["code"] == "INVALID_PROXY_SECRET"


def test_settings_fail_closed_outside_local_dev() -> None:
    with pytest.raises(ValidationError):
        Settings(app_env="production", rapidapi_proxy_secret=None, allow_dev_bypass=False)

    with pytest.raises(ValidationError):
        Settings(app_env="production", rapidapi_proxy_secret="too-short", allow_dev_bypass=False)

    with pytest.raises(ValidationError):
        Settings(app_env="production", rapidapi_proxy_secret="valid-16-char-secret", allow_dev_bypass=True)

    # "test" is no longer an implicit local-dev bypass environment (C9)
    with pytest.raises(ValidationError):
        Settings(app_env="test", rapidapi_proxy_secret=None, allow_dev_bypass=True)

    local_cfg = Settings(app_env="local", rapidapi_proxy_secret=None, allow_dev_bypass=True)
    assert local_cfg.proxy_secret_bypass_active is True


async def test_proxy_secret_runs_before_body_guard_buffering() -> None:
    settings = Settings(
        app_env="production",
        rapidapi_proxy_secret=SECRET,
        max_request_body_bytes=1024,
    )
    app = create_app(settings=settings, cache_client=InMemoryCache(), configure_app_logging=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Unauthenticated oversized request must get 401 (auth first), NOT 413 (C8)
        resp = await client.post(
            "/v1/url/ssrf-check",
            content=b'{"url":"https://example.com/' + (b"a" * 4096) + b'"}',
            headers={"Content-Type": "application/json"},
        )
    assert resp.status_code == 401


async def test_body_size_depth_and_content_type_guards() -> None:
    settings = Settings(
        app_env="local",
        allow_dev_bypass=True,
        max_request_body_bytes=1024,
        max_json_depth=4,
    )
    app = create_app(settings=settings, cache_client=InMemoryCache(), configure_app_logging=False)
    transport = httpx.ASGITransport(app=app)
    deep_json = b'{"a":{"b":{"c":{"d":{"e":1}}}}}'

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Oversized with Content-Length
        r_big = await client.post(
            "/v1/url/ssrf-check",
            content=b'{"url":"https://example.com/' + (b"a" * 2048) + b'"}',
            headers={"Content-Type": "application/json"},
        )
        # 2. Oversized chunked (no Content-Length)
        async def chunk_stream():
            for _ in range(8):
                yield b"a" * 256

        r_chunked = await client.post(
            "/v1/url/ssrf-check",
            content=chunk_stream(),
            headers={"Content-Type": "application/json"},
        )
        # 3. Deep JSON with missing Content-Type (C7)
        r_no_ct = await client.post(
            "/v1/url/ssrf-check",
            content=deep_json,
            headers={"Content-Type": ""},
        )
        # 4. Deep JSON with +json Content-Type (C7)
        r_plus_json = await client.post(
            "/v1/url/ssrf-check",
            content=deep_json,
            headers={"Content-Type": "application/vnd.api+json"},
        )
        # 5. Non-JSON Content-Type rejected with 415
        r_text = await client.post(
            "/v1/url/ssrf-check",
            content=b"hello",
            headers={"Content-Type": "text/plain"},
        )

    assert r_big.status_code == 413
    assert r_chunked.status_code == 413
    assert r_no_ct.status_code == 400 and r_no_ct.json()["error"]["code"] == "JSON_DEPTH_EXCEEDED"
    assert r_plus_json.status_code == 400 and r_plus_json.json()["error"]["code"] == "JSON_DEPTH_EXCEEDED"
    assert r_text.status_code == 415 and r_text.json()["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE"


async def test_404_405_and_500_return_standardized_envelope_with_null_data(strict_app) -> None:
    @strict_app.get("/_boom")
    async def _boom():
        raise RuntimeError("sensitive_internal_traceback_token")

    transport = httpx.ASGITransport(app=strict_app, raise_app_exceptions=False)
    headers = {"X-RapidAPI-Proxy-Secret": SECRET}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r404 = await client.get("/does-not-exist", headers=headers)
        r405 = await client.get("/v1/email/risk", headers=headers)
        r500 = await client.get("/_boom", headers=headers)

    for resp, code in ((r404, 404), (r405, 405), (r500, 500)):
        assert resp.status_code == code
        body = resp.json()
        assert body["ok"] is False
        assert body["data"] is None
        assert body["cached"] is False
        assert body["cache_ttl_seconds"] == 0
        assert body["request_id"]
        assert "error" in body and "code" in body["error"]
    assert "sensitive_internal_traceback_token" not in r500.text


async def test_validation_error_never_echoes_webhook_secret(strict_app) -> None:
    transport = httpx.ASGITransport(app=strict_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/v1/webhook/verify",
            headers={"X-RapidAPI-Proxy-Secret": SECRET},
            json={
                "payload": "hello",
                "signature": "sig_sensitive_value",
                "secret": "whsec_top_secret_never_leak",
                "scheme": "not-a-valid-scheme",
            },
        )

    assert resp.status_code == 422
    assert "whsec_top_secret_never_leak" not in resp.text
    assert "sig_sensitive_value" not in resp.text
    assert resp.json()["data"] is None
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


async def test_endpoint_caching_normalizes_urls_and_skips_degraded_results() -> None:
    cache = InMemoryCache()
    settings = Settings(app_env="production", rapidapi_proxy_secret=SECRET)
    dns = FakeDNSClient(
        a_records={
            "example.com": ["93.184.216.34"],
            "timeout.example": dns_error("timeout"),
        }
    )
    app = create_app(settings=settings, cache_client=cache, dns_client=dns, configure_app_logging=False)
    headers = {"X-RapidAPI-Proxy-Secret": SECRET}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        first = await client.post("/v1/url/ssrf-check", headers=headers, json={"url": "https://Example.COM:443"})
        second = await client.post("/v1/url/ssrf-check", headers=headers, json={"url": "https://example.com/#frag"})
        degraded = await client.post("/v1/url/ssrf-check", headers=headers, json={"url": "https://timeout.example/"})

    assert first.json()["cached"] is False
    assert first.json()["cache_ttl_seconds"] == 300
    assert second.json()["cached"] is True
    assert 0 < second.json()["cache_ttl_seconds"] <= 300
    # Degraded DNS timeout result must NOT be cached (C6, R7)
    assert degraded.json()["cached"] is False
    assert degraded.json()["cache_ttl_seconds"] == 0


async def test_cached_call_remaining_ttl_and_stale_shape_fallback() -> None:
    cache = InMemoryCache()
    now = [1000.0]

    async def compute() -> ServiceResult[SSRFCheckData]:
        return ServiceResult(data=SSRFCheckData(safe=True, risk_score=0))

    r1 = await cached_call(
        cache=cache,
        namespace="ssrf",
        key_payload={"url": "https://example.com/"},
        ttl=300,
        model=SSRFCheckData,
        compute=compute,
        request_id="r1",
        clock=lambda: now[0],
    )
    assert r1.cached is False
    assert r1.cache_ttl_seconds == 300

    now[0] = 1120.0
    r2 = await cached_call(
        cache=cache,
        namespace="ssrf",
        key_payload={"url": "https://example.com/"},
        ttl=300,
        model=SSRFCheckData,
        compute=compute,
        request_id="r2",
        clock=lambda: now[0],
    )
    assert r2.cached is True
    assert r2.cache_ttl_seconds == 180

    # Corrupt cached shape -> falls back cleanly to live compute instead of 500 (R8)
    key = cache.make_key("ssrf", {"url": "https://example.com/"})
    await cache.set_json(key, {"data": {"wrong_shape": True}, "expires_at": 9999.0}, 300)
    r3 = await cached_call(
        cache=cache,
        namespace="ssrf",
        key_payload={"url": "https://example.com/"},
        ttl=300,
        model=SSRFCheckData,
        compute=compute,
        request_id="r3",
        clock=lambda: now[0],
    )
    assert r3.cached is False
    assert r3.data.safe is True
