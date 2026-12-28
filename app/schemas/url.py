"""Schemas for /v1/url/* endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SSRFCheckRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/webhook",
                    "follow_redirects": True,
                    "max_hops": 3,
                }
            ]
        }
    )

    url: str = Field(..., min_length=1, max_length=2048, description="Target HTTP(S) URL to inspect.")
    follow_redirects: bool = Field(
        default=False,
        description="Follow HTTP redirects while SSRF-validating every hop before requesting.",
    )
    max_hops: int = Field(default=3, ge=0, le=5, description="Maximum redirect hops to follow (0-5).")

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        return value.strip()


class RedirectHop(BaseModel):
    hop: int
    url: str
    status_code: int | None = None
    location: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    safe: bool
    blocked_reasons: list[str] = Field(default_factory=list)


class SSRFCheckData(BaseModel):
    safe: bool
    risk_score: int = Field(..., ge=0, le=100)
    resolved_ips: list[str] = Field(default_factory=list)
    blocked_reasons: list[str] = Field(default_factory=list)
    redirect_chain: list[RedirectHop] = Field(default_factory=list)


class HeadersAuditRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com",
                }
            ]
        }
    )

    url: str = Field(..., min_length=1, max_length=2048, description="Public HTTP(S) URL to audit.")

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        return value.strip()


class HeaderFinding(BaseModel):
    header: str
    status: Literal["missing", "weak", "misconfigured"]
    severity: Literal["low", "medium", "high"]
    current_value: str | None = None
    issue: str


class TLSSummary(BaseModel):
    https: bool
    available: bool
    valid: bool | None = None
    protocol: str | None = None
    issuer: str | None = None
    subject: str | None = None
    expires_at: str | None = None
    days_until_expiry: int | None = None
    error: str | None = None


class HeadersAuditData(BaseModel):
    grade: Literal["A", "B", "C", "D", "F"]
    score: int = Field(..., ge=0, le=100)
    final_url: str
    status_code: int
    present_headers: dict[str, str] = Field(default_factory=dict)
    missing_or_weak: list[HeaderFinding] = Field(default_factory=list)
    tls: TLSSummary
    remediation: list[str] = Field(default_factory=list)
