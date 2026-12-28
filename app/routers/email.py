"""Email risk assessment endpoint: /v1/email/risk."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.cache.cached_call import cached_call
from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIResponse, STANDARD_ERRORS, error_responses
from app.schemas.email import EmailRiskData, EmailRiskRequest
from app.services.email_risk import evaluate_email_risk

router = APIRouter(prefix="/v1/email", tags=["Email Risk"])


@router.post(
    "/risk",
    operation_id="emailRisk",
    response_model=APIResponse[EmailRiskData],
    responses=error_responses(*STANDARD_ERRORS),
    summary="Score email risk with syntax, alias canonicalization, typo suggestions, disposable/role checks, MX, and RDAP",
)
async def email_risk_endpoint(body: EmailRiskRequest, request: Request) -> APIResponse[EmailRiskData]:
    request.app.state.ensure_initialized()
    request_id = getattr(request.state, "request_id", "-")
    settings: Settings = request.app.state.settings
    cache: RedisCacheClient = request.app.state.cache

    return await cached_call(
        cache=cache,
        namespace="email_risk",
        key_payload={"email": body.email.lower(), "include_rdap": body.include_rdap},
        ttl=settings.cache_ttl_email_risk_seconds,
        model=EmailRiskData,
        request_id=request_id,
        compute=lambda: evaluate_email_risk(
            body.email,
            include_rdap=body.include_rdap,
            cache=cache,
            cache_ttl_mx_seconds=settings.cache_ttl_mx_seconds,
            cache_ttl_rdap_seconds=settings.cache_ttl_rdap_seconds,
            rdap_not_found_cache_seconds=settings.rdap_not_found_cache_seconds,
            rdap_rate_limit_cache_seconds=settings.rdap_rate_limit_cache_seconds,
            dns_timeout_seconds=settings.dns_timeout_seconds,
            rdap_deadline_seconds=settings.rdap_deadline_seconds,
            rdap_max_response_bytes=settings.rdap_max_response_bytes,
            rdap_base_url=settings.rdap_base_url,
            user_agent=settings.user_agent,
            dns_client=request.app.state.dns_client,
            rdap_http_client=request.app.state.rdap_client,
        ),
    )
