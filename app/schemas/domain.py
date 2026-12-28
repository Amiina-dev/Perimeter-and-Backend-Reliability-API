"""Schemas for /v1/domain/* endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_DKIM_SELECTORS = ["default", "google", "selector1", "selector2"]


class DomainAuthPostureRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "domain": "example.com",
                    "selectors": ["default", "google", "selector1", "selector2"],
                    "include_rdap": True,
                }
            ]
        }
    )

    domain: str = Field(..., min_length=1, max_length=512, description="Domain name or URL to evaluate.")
    selectors: list[str] | None = Field(
        default=None,
        max_length=10,
        description="Optional DKIM selectors to probe (max 10; defaults to default, google, selector1, selector2).",
    )
    include_rdap: bool = Field(
        default=True,
        description="Query public RDAP (best-effort, cached) for domain age and registrar.",
    )

    @field_validator("domain")
    @classmethod
    def strip_domain(cls, value: str) -> str:
        return value.strip()

    @field_validator("selectors")
    @classmethod
    def validate_selectors(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in value:
            s = item.strip().lower()
            if not s:
                continue
            if len(s) > 63:
                raise ValueError(f"DKIM selector '{s[:16]}...' exceeds 63 characters.")
            if not all(ch.isalnum() or ch in {"-", "_"} for ch in s):
                raise ValueError(f"DKIM selector '{s}' contains invalid characters.")
            if s not in seen:
                seen.add(s)
                cleaned.append(s)
        return cleaned


class SPFPosture(BaseModel):
    present: bool
    record: str | None = None
    policy: str | None = None
    all_tag: str | None = None
    dns_lookup_count: int = 0
    void_lookup_count: int = 0
    exceeds_limit: bool = False
    permerror_risk: bool = False
    permerror_reasons: list[str] = Field(default_factory=list)
    mechanisms: list[str] = Field(default_factory=list)


class DMARCPosture(BaseModel):
    present: bool
    valid: bool = False
    errors: list[str] = Field(default_factory=list)
    inherited_from: str | None = None
    record: str | None = None
    p: str | None = None
    sp: str | None = None
    pct: int | None = None
    adkim: str | None = None
    aspf: str | None = None
    has_rua: bool = False
    has_ruf: bool = False
    rua: list[str] = Field(default_factory=list)
    ruf: list[str] = Field(default_factory=list)


class RDAPSummary(BaseModel):
    domain_age_days: int | None = None
    registered_at: str | None = None
    registrar: str | None = None


class DomainAuthPostureData(BaseModel):
    domain: str
    spf: SPFPosture
    dmarc: DMARCPosture
    dkim_found: list[str] = Field(default_factory=list)
    mx_count: int | None = Field(
        default=0,
        description="Number of usable MX hosts, or None if MX lookup failed transiently.",
    )
    rdap: RDAPSummary | None = None
    spoofing_risk: Literal["low", "medium", "high", "critical"]
    recommendations: list[str] = Field(default_factory=list)
