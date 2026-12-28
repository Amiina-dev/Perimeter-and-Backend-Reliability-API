"""Schemas for /v1/email/* endpoints."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class EmailRiskRequest(BaseModel):
    email: str = Field(..., min_length=1, max_length=320, description="Email address to evaluate.")
    include_rdap: bool = Field(
        default=True,
        description="Query public RDAP (best-effort, cached) for domain registration age.",
    )

    @field_validator("email")
    @classmethod
    def strip_email(cls, value: str) -> str:
        return value.strip()


class EmailRiskData(BaseModel):
    valid_syntax: bool
    normalized_email: str | None = None
    has_alias_tag: bool = False
    suggested_email: str | None = None
    disposable: bool = False
    free_provider: bool = False
    role_account: bool = False
    has_mx: bool = False
    domain_age_days: int | None = None
    domain_registered_at: str | None = None
    risk_score: int = Field(..., ge=0, le=100)
    signals: list[str] = Field(default_factory=list)
