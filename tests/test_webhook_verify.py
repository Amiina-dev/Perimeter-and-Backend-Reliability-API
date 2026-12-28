"""Unit and endpoint tests for stateless constant-time webhook HMAC verification."""

from __future__ import annotations

import base64
import hashlib
import hmac

import httpx

from app.schemas.webhook import WebhookVerifyRequest
from app.services.webhook_verify import verify_webhook_signature

SECRET = "super-secret-gateway-token"


def _sign(secret: str, payload: bytes, algo=hashlib.sha256) -> str:
    return hmac.new(secret.encode("utf-8"), payload, algo).hexdigest()


def test_hmac_sha256_valid_invalid_and_unsigned_timestamp_warning() -> None:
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
    assert ok.data.valid is True
    assert ok.data.age_seconds == 50
    assert ok.data.replay_safe is True
    assert "timestamp_not_covered_by_signature" in ok.warnings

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
    assert bad.data.valid is False
    assert bad.data.reason == "invalid_signature"


def test_signed_payload_template_cryptographically_binds_timestamp() -> None:
    payload = '{"event":"order.created"}'
    ts = 1_700_000_000
    secret = "whsec_bound_secret"
    sig = _sign(secret, f"{ts}.{payload}".encode("utf-8"), hashlib.sha256)

    res = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=sig,
            secret=secret,
            scheme="hmac-sha256",
            timestamp=ts,
            signed_payload_template="{timestamp}.{payload}",
            tolerance_seconds=300,
        ),
        now_ts=ts + 10,
    )
    assert res.data.valid is True
    assert res.data.replay_safe is True
    assert res.warnings == []

    # Tampering timestamp invalidates the signature
    tampered = verify_webhook_signature(
        WebhookVerifyRequest(
            payload=payload,
            signature=sig,
            secret=secret,
            scheme="hmac-sha256",
            timestamp=ts + 1,
            signed_payload_template="{timestamp}.{payload}",
            tolerance_seconds=300,
        ),
        now_ts=ts + 10,
    )
    assert tampered.data.valid is False
    assert tampered.data.reason == "invalid_signature"


def test_non_ascii_signature_and_unicode_digits_and_invalid_inputs() -> None:
    # Non-ASCII signature must return invalid_signature, NEVER raise TypeError (C3)
    res_non_ascii = verify_webhook_signature(
        WebhookVerifyRequest(
            payload="hello",
            signature="\u00e9\u00e9",
            secret="whsec_k",
            scheme="hmac-sha256",
        )
    )
    assert res_non_ascii.data.valid is False
    assert res_non_ascii.data.reason == "invalid_signature"
    assert "no_timestamp_replay_window_not_enforced" in res_non_ascii.warnings

    # Unicode digits in Stripe t= must be rejected cleanly (P5)
    res_unicode_ts = verify_webhook_signature(
        WebhookVerifyRequest(
            payload="hello",
            signature="t=\u0661\u0662\u0663,v1=deadbeef",
            secret="whsec_k",
            scheme="stripe",
        )
    )
    assert res_unicode_ts.data.valid is False
    assert res_unicode_ts.data.reason == "malformed_stripe_signature"

    # Invalid ISO timestamp
    res_bad_ts = verify_webhook_signature(
        WebhookVerifyRequest(
            payload="hello",
            signature="deadbeef",
            secret="whsec_k",
            scheme="hmac-sha256",
            timestamp="not-a-timestamp",
        )
    )
    assert res_bad_ts.data.valid is False
    assert res_bad_ts.data.reason == "invalid_timestamp"

    # Invalid base64 payload
    res_bad_b64 = verify_webhook_signature(
        WebhookVerifyRequest(
            payload="!!!not-base64!!!",
            payload_encoding="base64",
            signature="deadbeef",
            secret="whsec_k",
            scheme="hmac-sha256",
        )
    )
    assert res_bad_b64.data.valid is False
    assert res_bad_b64.data.reason == "invalid_base64_payload"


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
    assert res.data.valid is True
    assert res.data.replay_safe is None
    assert "no_timestamp_replay_window_not_enforced" in res.warnings


def test_github_and_stripe_schemes() -> None:
    payload = '{"zen":"Keep it logically awesome."}'
    secret = "gh_secret"
    hex_sig = _sign(secret, payload.encode("utf-8"), hashlib.sha256)

    assert verify_webhook_signature(
        WebhookVerifyRequest(payload=payload, signature=f"sha256={hex_sig}", secret=secret, scheme="github")
    ).data.valid is True

    missing_prefix = verify_webhook_signature(
        WebhookVerifyRequest(payload=payload, signature=hex_sig, secret=secret, scheme="github")
    )
    assert missing_prefix.data.valid is False
    assert missing_prefix.data.reason == "missing_sha256_prefix"

    ts = 1_700_000_000
    valid_v1 = _sign(secret, f"{ts}.{payload}".encode("utf-8"), hashlib.sha256)
    header = f"t={ts},v1=deadbeef,v1={valid_v1}"

    ok = verify_webhook_signature(
        WebhookVerifyRequest(payload=payload, signature=header, secret=secret, scheme="stripe", tolerance_seconds=300),
        now_ts=ts + 120,
    )
    assert ok.data.valid is True
    assert ok.warnings == []

    expired = verify_webhook_signature(
        WebhookVerifyRequest(payload=payload, signature=header, secret=secret, scheme="stripe", tolerance_seconds=300),
        now_ts=ts + 601,
    )
    assert expired.data.valid is False
    assert expired.data.reason == "timestamp_expired"

    future = verify_webhook_signature(
        WebhookVerifyRequest(payload=payload, signature=header, secret=secret, scheme="stripe", tolerance_seconds=300),
        now_ts=ts - 500,
    )
    assert future.data.valid is False
    assert future.data.reason == "timestamp_in_future"


async def test_webhook_endpoint_non_ascii_and_oversized_payload_and_no_secret_leak(strict_app) -> None:
    payload = '{"ok":1}'
    secret = "whsec_must_not_appear_anywhere"
    sig = "sha256=" + _sign(secret, payload.encode("utf-8"), hashlib.sha256)

    transport = httpx.ASGITransport(app=strict_app, raise_app_exceptions=False)
    headers = {"X-RapidAPI-Proxy-Secret": SECRET}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ok = await client.post(
            "/v1/webhook/verify",
            headers=headers,
            json={"payload": payload, "signature": sig, "secret": secret, "scheme": "github"},
        )
        non_ascii = await client.post(
            "/v1/webhook/verify",
            headers=headers,
            json={"payload": payload, "signature": "\u00e9\u00e9", "secret": secret, "scheme": "hmac-sha256"},
        )
        oversized = await client.post(
            "/v1/webhook/verify",
            headers=headers,
            json={"payload": "a" * 200_005, "signature": sig, "secret": secret, "scheme": "github"},
        )

    assert ok.status_code == 200
    assert secret not in ok.text and sig not in ok.text
    assert ok.json()["cached"] is False and ok.json()["cache_ttl_seconds"] == 0
    assert non_ascii.status_code == 200
    assert non_ascii.json()["data"]["reason"] == "invalid_signature"
    assert oversized.status_code == 422
