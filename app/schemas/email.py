"""Schemas for /v1/email/* endpoints."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EmailRiskRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "email": "Jane.Doe+signup@gmail.com",
                    "include_rdap": True,
                }
            ]
        }
    )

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
    has_mx: bool | None = Field(
        default=None,
        description="True if valid MX records exist, False if definitively absent/null-MX, None if DNS timed out.",
    )
    domain_age_days: int | None = None
    domain_registered_at: str | None = None
    risk_score: int = Field(..., ge=0, le=100)
    signals: list[str] = Field(default_factory=list)
