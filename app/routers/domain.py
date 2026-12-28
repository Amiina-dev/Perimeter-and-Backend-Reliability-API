"""Domain email authentication posture endpoint: /v1/domain/auth-posture."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail
from app.schemas.domain import (
    DEFAULT_DKIM_SELECTORS,
    DomainAuthPostureData,
    DomainAuthPostureRequest,
)
from app.services.dns_auth import evaluate_domain_auth_posture, normalize_domain

router = APIRouter(prefix="/v1/domain", tags=["Domain Posture"])


@router.post(
    "/auth-posture",
    response_model=APIResponse[DomainAuthPostureData],
    summary="Inspect SPF (with RFC 7208 10-lookup counter), DMARC, DKIM, MX, and RDAP posture",
)
async def domain_auth_posture_endpoint(
    body: DomainAuthPostureRequest,
    request: Request,
) -> APIResponse[DomainAuthPostureData] | JSONResponse:
    request_id = getattr(request.state, "request_id", "-")
    settings: Settings = request.app.state.settings
    cache: RedisCacheClient = request.app.state.cache
    ttl = settings.cache_ttl_domain_auth_seconds

    try:
        normalized = normalize_domain(body.domain)
    except ValueError as exc:
        err = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(code="INVALID_DOMAIN", message=str(exc)),
        )
        return JSONResponse(status_code=400, content=err.model_dump())

    selectors = body.selectors if body.selectors is not None else list(DEFAULT_DKIM_SELECTORS)
    cache_key = cache.make_key(
        "domain_auth",
        {
            "domain": normalized,
            "selectors": sorted(selectors),
            "include_rdap": body.include_rdap,
        },
    )

    cached_entry = await cache.get_json(cache_key)
    if isinstance(cached_entry, dict) and "data" in cached_entry:
        return APIResponse[DomainAuthPostureData](
            request_id=request_id,
            cached=True,
            cache_ttl_seconds=ttl,
            data=DomainAuthPostureData.model_validate(cached_entry["data"]),
            warnings=list(cached_entry.get("warnings", [])),
        )

    data, warnings = await evaluate_domain_auth_posture(
        normalized,
        selectors=selectors,
        include_rdap=body.include_rdap,
        cache=cache,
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

    return APIResponse[DomainAuthPostureData](
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=ttl,
        data=data,
        warnings=warnings,
    )
