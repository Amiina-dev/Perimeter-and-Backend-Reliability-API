"""Unit and endpoint tests for stateless constant-time webhook HMAC verification."""

from __future__ import annotations

import base64
import hashlib
import hmac

import httpx

from app.schemas.webhook import WebhookVerifyRequest
from app.services.webhook_verify import verify_webhook_signature


def _sign(secret: str, payload: bytes, algo=hashlib.sha256) -> str:
    return hmac.new(secret.encode("utf-8"), payload, algo).hexdigest()


def test_hmac_sha256_valid_and_invalid() -> None:
    payload = '{"event":"invoice.paid","id":"inv_123"}'
    secret = "whsec_test_256"
    sig = _sign(secret, payload.encode("utf-8"), hashlib.sha256)

    ok = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=sig,
            secret=secret,
            scheme="hmac-sha256",
            timestamp=1_700_000_000,
            tolerance_seconds=300,
        ),
        now_ts=1_700_000_050,
    )
    assert ok.valid is True
    assert ok.age_seconds == 50
    assert ok.replay_safe is True
    assert ok.reason == "valid"

    bad = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature="0" * 64,
            secret=secret,
            scheme="hmac-sha256",
            timestamp=1_700_000_000,
            tolerance_seconds=300,
        ),
        now_ts=1_700_000_050,
    )
    assert bad.valid is False
    assert bad.reason == "invalid_signature"


def test_hmac_sha512_with_base64_payload() -> None:
    raw_bytes = b'{"raw":true}\n'
    b64_payload = base64.b64encode(raw_bytes).decode("ascii")
    secret = "whsec_test_512"
    sig = "sha512=" + _sign(secret, raw_bytes, hashlib.sha512)

    res = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=b64_payload,
            payload_encoding="base64",
            signature=sig,
            secret=secret,
            scheme="hmac-sha512",
        ),
        now_ts=1_700_000_100,
    )
    assert res.valid is True
    assert res.replay_safe is None
    assert res.age_seconds is None
    assert res.reason == "valid"


def test_github_scheme_requires_sha256_prefix() -> None:
    payload = '{"zen":"Keep it logically awesome."}'
    secret = "gh_secret"
    hex_sig = _sign(secret, payload.encode("utf-8"), hashlib.sha256)

    valid = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=f"sha256={hex_sig}",
            secret=secret,
            scheme="github",
        )
    )
    assert valid.valid is True

    missing_prefix = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=hex_sig,
            secret=secret,
            scheme="github",
        )
    )
    assert missing_prefix.valid is False
    assert missing_prefix.reason == "missing_sha256_prefix"


def test_stripe_scheme_valid_key_rotation_and_expired_replay() -> None:
    payload = '{"id":"evt_1","type":"charge.succeeded"}'
    secret = "whsec_stripe_secret"
    ts = 1_700_000_000
    signed = f"{ts}.{payload}".encode("utf-8")
    valid_v1 = _sign(secret, signed, hashlib.sha256)
    header = f"t={ts},v1=deadbeef,v1={valid_v1}"

    ok = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=header,
            secret=secret,
            scheme="stripe",
            tolerance_seconds=300,
        ),
        now_ts=ts + 120,
    )
    assert ok.valid is True
    assert ok.age_seconds == 120
    assert ok.replay_safe is True
    assert ok.reason == "valid"

    expired = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=header,
            secret=secret,
            scheme="stripe",
            tolerance_seconds=300,
        ),
        now_ts=ts + 601,
    )
    assert expired.valid is False
    assert expired.age_seconds == 601
    assert expired.replay_safe is False
    assert expired.reason == "timestamp_expired"

    future = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=header,
            secret=secret,
            scheme="stripe",
            tolerance_seconds=300,
        ),
        now_ts=ts - 500,
    )
    assert future.valid is False
    assert future.replay_safe is False
    assert future.reason == "timestamp_in_future"


async def test_webhook_endpoint_never_caches_or_leaks_secret(strict_app) -> None:
    payload = '{"ok":1}'
    secret = "whsec_must_not_appear_anywhere"
    sig = "sha256=" + _sign(secret, payload.encode("utf-8"), hashlib.sha256)

    transport = httpx.ASGITransport(app=strict_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/v1/webhook/verify",
            headers={"X-RapidAPI-Proxy-Secret": "super-secret-gateway-token"},
            json={
                "payload": payload,
                "signature": sig,
                "secret": secret,
                "scheme": "github",
            },
        )

    assert resp.status_code == 200
    assert secret not in resp.text
    assert sig not in resp.text
    body = resp.json()
    assert body["ok"] is True
    assert body["cached"] is False
    assert body["cache_ttl_seconds"] == 0
    assert body["data"]["valid"] is True
