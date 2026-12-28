"""Stateless, constant-time HMAC webhook signature verification with replay-window enforcement."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time
from datetime import datetime, timezone

from app.schemas.webhook import WebhookVerifyData, WebhookVerifyRequest


def _decode_payload(payload: str, encoding: str) -> bytes | None:
    if encoding == "base64":
        try:
            return base64.b64decode(payload.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None
    return payload.encode("utf-8")


def _parse_timestamp(raw: int | str | None) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        return int(text)
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _parse_stripe_header(header_value: str) -> tuple[str | None, list[str]]:
    """Parse Stripe-Signature header into (timestamp_str, list_of_v1_signatures)."""
    timestamp_str: str | None = None
    v1_signatures: list[str] = []

    for part in header_value.split(","):
        segment = part.strip()
        if not segment or "=" not in segment:
            continue
        key, _, val = segment.partition("=")
        k = key.strip()
        v = val.strip()
        if k == "t" and v:
            timestamp_str = v
        elif k == "v1" and v:
            v1_signatures.append(v.lower())

    return timestamp_str, v1_signatures


def _constant_time_hmac_match(provided: str, digest_bytes: bytes) -> bool:
    """Compare provided signature against hex and base64 encodings in constant time."""
    expected_hex = digest_bytes.hex()
    expected_b64 = base64.b64encode(digest_bytes).decode("ascii")
    hex_match = hmac.compare_digest(provided.lower(), expected_hex)
    b64_match = hmac.compare_digest(provided, expected_b64)
    return bool(hex_match or b64_match)


def _evaluate_replay_window(
    event_ts: int | None,
    *,
    now_ts: int,
    tolerance_seconds: int,
) -> tuple[int | None, bool | None, str | None]:
    if event_ts is None:
        return None, None, None
    age_seconds = now_ts - event_ts
    if age_seconds > tolerance_seconds:
        return age_seconds, False, "timestamp_expired"
    if age_seconds < -tolerance_seconds:
        return age_seconds, False, "timestamp_in_future"
    return age_seconds, True, None


def verify_webhook_signature(
    req: WebhookVerifyRequest,
    *,
    now_ts: int | None = None,
) -> WebhookVerifyData:
    """Verify HMAC webhook signatures in constant time without logging secrets or signatures."""
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    payload_bytes = _decode_payload(req.payload, req.payload_encoding)
    if payload_bytes is None:
        return WebhookVerifyData(
            valid=False,
            scheme=req.scheme,
            age_seconds=None,
            replay_safe=None,
            reason="invalid_base64_payload",
        )

    secret_bytes = req.secret.encode("utf-8")
    raw_sig = req.signature.strip()

    if req.scheme == "stripe":
        t_str, v1_sigs = _parse_stripe_header(raw_sig)
        if not t_str or not t_str.isdigit() or not v1_sigs:
            return WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=None,
                replay_safe=False,
                reason="malformed_stripe_signature",
            )
        header_ts = int(t_str)

        if req.timestamp is not None:
            explicit_ts = _parse_timestamp(req.timestamp)
            if explicit_ts is None:
                return WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=None,
                    replay_safe=False,
                    reason="invalid_timestamp",
                )
            if explicit_ts != header_ts:
                age_seconds, replay_safe, _ = _evaluate_replay_window(
                    header_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
                )
                return WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=age_seconds,
                    replay_safe=replay_safe,
                    reason="timestamp_mismatch",
                )

        age_seconds, replay_safe, replay_error = _evaluate_replay_window(
            header_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
        )
        signed_payload = f"{t_str}.".encode("utf-8") + payload_bytes
        expected_hex = hmac.new(secret_bytes, signed_payload, hashlib.sha256).hexdigest()

        # Check every v1 candidate without short-circuiting to maintain uniform timing
        sig_valid = False
        for candidate in v1_sigs:
            if hmac.compare_digest(candidate, expected_hex):
                sig_valid = True

        if not sig_valid:
            return WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason="invalid_signature",
            )
        if replay_error is not None:
            return WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason=replay_error,
            )
        return WebhookVerifyData(
            valid=True,
            scheme=req.scheme,
            age_seconds=age_seconds,
            replay_safe=replay_safe,
            reason="valid",
        )

    # Non-Stripe schemes: validate optional timestamp if supplied
    event_ts: int | None = None
    if req.timestamp is not None:
        event_ts = _parse_timestamp(req.timestamp)
        if event_ts is None:
            return WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=None,
                replay_safe=False,
                reason="invalid_timestamp",
            )

    age_seconds, replay_safe, replay_error = _evaluate_replay_window(
        event_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
    )

    if req.scheme == "github":
        if not raw_sig.lower().startswith("sha256="):
            return WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason="missing_sha256_prefix",
            )
        provided_hex = raw_sig[7:].strip().lower()
        expected_hex = hmac.new(secret_bytes, payload_bytes, hashlib.sha256).hexdigest()
        sig_valid = hmac.compare_digest(provided_hex, expected_hex)
    elif req.scheme == "hmac-sha256":
        provided = raw_sig[7:].strip() if raw_sig.lower().startswith("sha256=") else raw_sig
        digest = hmac.new(secret_bytes, payload_bytes, hashlib.sha256).digest()
        sig_valid = _constant_time_hmac_match(provided, digest)
    elif req.scheme == "hmac-sha512":
        provided = raw_sig[7:].strip() if raw_sig.lower().startswith("sha512=") else raw_sig
        digest = hmac.new(secret_bytes, payload_bytes, hashlib.sha512).digest()
        sig_valid = _constant_time_hmac_match(provided, digest)
    else:
        return WebhookVerifyData(
            valid=False,
            scheme=req.scheme,
            age_seconds=age_seconds,
            replay_safe=replay_safe,
            reason="unsupported_scheme",
        )

    if not sig_valid:
        return WebhookVerifyData(
            valid=False,
            scheme=req.scheme,
            age_seconds=age_seconds,
            replay_safe=replay_safe,
            reason="invalid_signature",
        )
    if replay_error is not None:
        return WebhookVerifyData(
            valid=False,
            scheme=req.scheme,
            age_seconds=age_seconds,
            replay_safe=replay_safe,
            reason=replay_error,
        )
    return WebhookVerifyData(
        valid=True,
        scheme=req.scheme,
        age_seconds=age_seconds,
        replay_safe=replay_safe,
        reason="valid",
    )
