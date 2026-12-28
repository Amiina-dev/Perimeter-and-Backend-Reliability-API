"""Schemas for /v1/webhook/* endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class WebhookVerifyRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "payload": "{\"event\":\"push\"}",
                    "payload_encoding": "raw",
                    "signature": "sha256=5d41402abc4b2a76b9719d911017c592",
                    "secret": "whsec_example_secret",
                    "scheme": "github",
                    "tolerance_seconds": 300,
                }
            ]
        }
    )

    payload: str = Field(..., max_length=200_000, description="Raw webhook payload string or base64-encoded bytes.")
    payload_encoding: Literal["raw", "base64"] = Field(
        default="raw",
        description="Whether payload is raw UTF-8 text or base64-encoded original bytes.",
    )
    signature: str = Field(..., min_length=1, max_length=2048, description="Signature header value.")
    secret: str = Field(..., min_length=1, max_length=1024, description="Shared HMAC webhook secret.")
    scheme: Literal["hmac-sha256", "hmac-sha512", "stripe", "github"] = Field(
        ...,
        description="Webhook signature scheme to verify.",
    )
    timestamp: int | str | None = Field(
        default=None,
        description="Optional Unix epoch seconds or ISO-8601 timestamp for replay-window validation.",
    )
    signed_payload_template: str | None = Field(
        default=None,
        max_length=64,
        description=(
            "Optional template binding timestamp and payload for generic hmac-sha256/hmac-sha512 schemes "
            "(e.g. '{timestamp}.{payload}'). Must include both '{timestamp}' and '{payload}'."
        ),
    )
    tolerance_seconds: int = Field(
        default=300,
        ge=0,
        le=86_400,
        description="Maximum allowed timestamp age/skew in seconds.",
    )

    @field_validator("signed_payload_template")
    @classmethod
    def validate_template(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "{timestamp}" not in value or "{payload}" not in value:
            raise ValueError("signed_payload_template must contain both '{timestamp}' and '{payload}'.")
        return value

    def __repr__(self) -> str:
        return (
            f"WebhookVerifyRequest(scheme={self.scheme!r}, "
            f"payload_encoding={self.payload_encoding!r}, "
            f"signature='[REDACTED]', secret='[REDACTED]', "
            f"timestamp={self.timestamp!r}, tolerance_seconds={self.tolerance_seconds!r})"
        )


class WebhookVerifyData(BaseModel):
    valid: bool
    scheme: str
    age_seconds: int | None = None
    replay_safe: bool | None = None
    reason: str
