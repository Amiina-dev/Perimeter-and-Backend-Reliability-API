"""Stateless, constant-time HMAC webhook signature verification with replay-window enforcement.

Security guarantees:
- All constant-time comparisons operate on UTF-8 ``bytes`` so non-ASCII signatures never trigger
  ``TypeError`` / 500 (C3).
- ASCII digit enforcement on Unix timestamps (P5).
- Optional ``signed_payload_template`` binds timestamps into HMAC for generic schemes; otherwise
  explicit warnings note when timestamps are absent or unsigned (P5).
- Never logs raw secrets or full signatures.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time
from datetime import datetime, timezone

from app.schemas.webhook import WebhookVerifyData, WebhookVerifyRequest
from app.services.result import ServiceResult


def _decode_payload(payload: str, encoding: str) -> bytes | None:
    if encoding == "base64":
        try:
            return base64.b64decode(payload.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None
    return payload.encode("utf-8")


def _is_ascii_int(text: str) -> bool:
    if not text or not text.isascii():
        return False
    body = text[1:] if text[0] == "-" else text
    return bool(body) and body.isdigit()


def _parse_timestamp(raw: int | str | None) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    if _is_ascii_int(text):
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


def _const_eq_bytes(a: str, b: str) -> bool:
    """Constant-time equality on UTF-8 bytes (never raises TypeError on non-ASCII strings)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _constant_time_hmac_match(provided: str, digest_bytes: bytes) -> bool:
    """Compare provided signature against hex and base64 encodings in constant time."""
    expected_hex = digest_bytes.hex()
    expected_b64 = base64.b64encode(digest_bytes).decode("ascii")
    hex_match = _const_eq_bytes(provided.lower(), expected_hex)
    b64_match = _const_eq_bytes(provided, expected_b64)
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


def _render_signed_payload(template: str, timestamp_raw: int | str, payload_bytes: bytes) -> bytes:
    """Safely expand ``signed_payload_template`` with raw timestamp text and exact payload bytes."""
    ts_bytes = str(timestamp_raw).strip().encode("utf-8")
    sentinel = "\x00__PAYLOAD__\x00"
    rendered = template.replace("{timestamp}", ts_bytes.decode("utf-8")).replace("{payload}", sentinel)
    parts = rendered.split(sentinel)
    return payload_bytes.join(part.encode("utf-8") for part in parts)


def verify_webhook_signature(
    req: WebhookVerifyRequest,
    *,
    now_ts: int | None = None,
) -> ServiceResult[WebhookVerifyData]:
    """Verify HMAC webhook signatures in constant time without logging secrets or signatures."""
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    warnings: list[str] = []

    payload_bytes = _decode_payload(req.payload, req.payload_encoding)
    if payload_bytes is None:
        return ServiceResult(
            data=WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=None,
                replay_safe=None,
                reason="invalid_base64_payload",
            ),
            warnings=warnings,
        )

    secret_bytes = req.secret.encode("utf-8")
    raw_sig = req.signature.strip()

    if req.scheme == "stripe":
        t_str, v1_sigs = _parse_stripe_header(raw_sig)
        if not t_str or not (t_str.isascii() and t_str.isdigit()) or not v1_sigs:
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=None,
                    replay_safe=False,
                    reason="malformed_stripe_signature",
                ),
                warnings=warnings,
            )
        header_ts = int(t_str)

        if req.timestamp is not None:
            explicit_ts = _parse_timestamp(req.timestamp)
            if explicit_ts is None:
                return ServiceResult(
                    data=WebhookVerifyData(
                        valid=False,
                        scheme=req.scheme,
                        age_seconds=None,
                        replay_safe=False,
                        reason="invalid_timestamp",
                    ),
                    warnings=warnings,
                )
            if explicit_ts != header_ts:
                age_seconds, replay_safe, _ = _evaluate_replay_window(
                    header_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
                )
                return ServiceResult(
                    data=WebhookVerifyData(
                        valid=False,
                        scheme=req.scheme,
                        age_seconds=age_seconds,
                        replay_safe=replay_safe,
                        reason="timestamp_mismatch",
                    ),
                    warnings=warnings,
                )

        age_seconds, replay_safe, replay_error = _evaluate_replay_window(
            header_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
        )
        signed_payload = f"{t_str}.".encode("utf-8") + payload_bytes
        expected_hex = hmac.new(secret_bytes, signed_payload, hashlib.sha256).hexdigest()

        # Check every v1 candidate without short-circuiting to maintain uniform timing
        sig_valid = False
        for candidate in v1_sigs:
            if _const_eq_bytes(candidate, expected_hex):
                sig_valid = True

        if not sig_valid:
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=age_seconds,
                    replay_safe=replay_safe,
                    reason="invalid_signature",
                ),
                warnings=warnings,
            )
        if replay_error is not None:
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=age_seconds,
                    replay_safe=replay_safe,
                    reason=replay_error,
                ),
                warnings=warnings,
            )
        return ServiceResult(
            data=WebhookVerifyData(
                valid=True,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason="valid",
            ),
            warnings=warnings,
        )

    # Non-Stripe schemes
    event_ts: int | None = None
    if req.timestamp is not None:
        event_ts = _parse_timestamp(req.timestamp)
        if event_ts is None:
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=None,
                    replay_safe=False,
                    reason="invalid_timestamp",
                ),
                warnings=warnings,
            )

    if req.signed_payload_template is not None and req.scheme in {"hmac-sha256", "hmac-sha512"}:
        if req.timestamp is None:
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=None,
                    replay_safe=False,
                    reason="missing_timestamp",
                ),
                warnings=warnings,
            )
        signing_bytes = _render_signed_payload(req.signed_payload_template, req.timestamp, payload_bytes)
    else:
        signing_bytes = payload_bytes
        if req.timestamp is None:
            warnings.append("no_timestamp_replay_window_not_enforced")
        else:
            warnings.append("timestamp_not_covered_by_signature")

    age_seconds, replay_safe, replay_error = _evaluate_replay_window(
        event_ts, now_ts=current_ts, tolerance_seconds=req.tolerance_seconds
    )

    if req.scheme == "github":
        if not raw_sig.lower().startswith("sha256="):
            return ServiceResult(
                data=WebhookVerifyData(
                    valid=False,
                    scheme=req.scheme,
                    age_seconds=age_seconds,
                    replay_safe=replay_safe,
                    reason="missing_sha256_prefix",
                ),
                warnings=warnings,
            )
        provided_hex = raw_sig[7:].strip().lower()
        expected_hex = hmac.new(secret_bytes, signing_bytes, hashlib.sha256).hexdigest()
        sig_valid = _const_eq_bytes(provided_hex, expected_hex)
    elif req.scheme == "hmac-sha256":
        provided = raw_sig[7:].strip() if raw_sig.lower().startswith("sha256=") else raw_sig
        digest = hmac.new(secret_bytes, signing_bytes, hashlib.sha256).digest()
        sig_valid = _constant_time_hmac_match(provided, digest)
    elif req.scheme == "hmac-sha512":
        provided = raw_sig[7:].strip() if raw_sig.lower().startswith("sha512=") else raw_sig
        digest = hmac.new(secret_bytes, signing_bytes, hashlib.sha512).digest()
        sig_valid = _constant_time_hmac_match(provided, digest)
    else:
        return ServiceResult(
            data=WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason="unsupported_scheme",
            ),
            warnings=warnings,
        )

    if not sig_valid:
        return ServiceResult(
            data=WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason="invalid_signature",
            ),
            warnings=warnings,
        )
    if replay_error is not None:
        return ServiceResult(
            data=WebhookVerifyData(
                valid=False,
                scheme=req.scheme,
                age_seconds=age_seconds,
                replay_safe=replay_safe,
                reason=replay_error,
            ),
            warnings=warnings,
        )
    return ServiceResult(
        data=WebhookVerifyData(
            valid=True,
            scheme=req.scheme,
            age_seconds=age_seconds,
            replay_safe=replay_safe,
            reason="valid",
        ),
        warnings=warnings,
    )
