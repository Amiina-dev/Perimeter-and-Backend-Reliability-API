"""Domain email authentication posture endpoint: /v1/domain/auth-posture."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.cache.cached_call import cached_call
from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail, STANDARD_ERRORS, error_responses
from app.schemas.domain import (
    DEFAULT_DKIM_SELECTORS,
    DomainAuthPostureData,
    DomainAuthPostureRequest,
)
from app.services.dns_auth import evaluate_domain_auth_posture
from app.services.domain_utils import normalize_domain

router = APIRouter(prefix="/v1/domain", tags=["Domain Posture"])


@router.post(
    "/auth-posture",
    operation_id="domainAuthPosture",
    response_model=APIResponse[DomainAuthPostureData],
    responses=error_responses(*STANDARD_ERRORS),
    summary="Inspect SPF (with RFC 7208 10-lookup counter), DMARC, DKIM, MX, and RDAP posture",
)
async def domain_auth_posture_endpoint(
    body: DomainAuthPostureRequest,
    request: Request,
) -> APIResponse[DomainAuthPostureData] | JSONResponse:
    request.app.state.ensure_initialized()
    request_id = getattr(request.state, "request_id", "-")
    settings: Settings = request.app.state.settings
    cache: RedisCacheClient = request.app.state.cache

    try:
        normalized = normalize_domain(body.domain)
    except ValueError as exc:
        err = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(code="INVALID_DOMAIN", message=str(exc)),
        )
        return JSONResponse(status_code=400, content=err.model_dump(mode="json"))

    selectors = (
        body.selectors if body.selectors is not None else list(DEFAULT_DKIM_SELECTORS)
    )[: settings.dkim_max_selectors]

    return await cached_call(
        cache=cache,
        namespace="domain_auth",
        key_payload={
            "domain": normalized,
            "selectors": sorted(selectors),
            "include_rdap": body.include_rdap,
        },
        ttl=settings.cache_ttl_domain_auth_seconds,
        model=DomainAuthPostureData,
        request_id=request_id,
        compute=lambda: evaluate_domain_auth_posture(
            normalized,
            selectors=selectors,
            include_rdap=body.include_rdap,
            cache=cache,
            cache_ttl_rdap_seconds=settings.cache_ttl_rdap_seconds,
            rdap_not_found_cache_seconds=settings.rdap_not_found_cache_seconds,
            rdap_rate_limit_cache_seconds=settings.rdap_rate_limit_cache_seconds,
            dns_timeout_seconds=settings.dns_timeout_seconds,
            rdap_deadline_seconds=settings.rdap_deadline_seconds,
            rdap_max_response_bytes=settings.rdap_max_response_bytes,
            rdap_base_url=settings.rdap_base_url,
            deadline_seconds=settings.domain_auth_deadline_seconds,
            spf_max_recursion_depth=settings.spf_max_recursion_depth,
            spf_max_dns_lookups=settings.spf_max_dns_lookups,
            spf_max_void_lookups=settings.spf_max_void_lookups,
            dkim_max_selectors=settings.dkim_max_selectors,
            user_agent=settings.user_agent,
            dns_client=request.app.state.dns_client,
            rdap_http_client=request.app.state.rdap_client,
        ),
    )
