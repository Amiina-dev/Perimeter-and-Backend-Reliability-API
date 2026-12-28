"""Email risk assessment endpoint: /v1/email/risk."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIResponse
from app.schemas.email import EmailRiskData, EmailRiskRequest
from app.services.email_risk import evaluate_email_risk

router = APIRouter(prefix="/v1/email", tags=["Email Risk"])


@router.post(
    "/risk",
    response_model=APIResponse[EmailRiskData],
    summary="Score email risk with syntax, alias canonicalization, typo suggestions, disposable/role checks, MX, and RDAP",
)
async def email_risk_endpoint(body: EmailRiskRequest, request: Request) -> APIResponse[EmailRiskData]:
    request_id = getattr(request.state, "request_id", "-")
    settings: Settings = request.app.state.settings
    cache: RedisCacheClient = request.app.state.cache
    ttl = settings.cache_ttl_email_risk_seconds

    cache_key = cache.make_key(
        "email_risk",
        {"email": body.email.lower(), "include_rdap": body.include_rdap},
    )

    cached_entry = await cache.get_json(cache_key)
    if isinstance(cached_entry, dict) and "data" in cached_entry:
        return APIResponse[EmailRiskData](
            request_id=request_id,
            cached=True,
            cache_ttl_seconds=ttl,
            data=EmailRiskData.model_validate(cached_entry["data"]),
            warnings=list(cached_entry.get("warnings", [])),
        )

    data, warnings = await evaluate_email_risk(
        body.email,
        include_rdap=body.include_rdap,
        cache=cache,
        cache_ttl_mx_seconds=settings.cache_ttl_mx_seconds,
        cache_ttl_rdap_seconds=settings.cache_ttl_rdap_seconds,
        dns_timeout_seconds=settings.dns_timeout_seconds,
        rdap_timeout_seconds=settings.rdap_timeout_seconds,
        user_agent=settings.user_agent,
    )

    await cache.set_json(
        cache_key,
        {"data": data.model_dump(), "warnings": warnings},
        ttl,
    )

    return APIResponse[EmailRiskData](
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=ttl,
        data=data,
        warnings=warnings,
    )
