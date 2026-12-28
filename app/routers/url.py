"""URL security endpoints: /v1/url/ssrf-check and /v1/url/headers-audit."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail
from app.schemas.url import (
    HeadersAuditData,
    HeadersAuditRequest,
    SSRFCheckData,
    SSRFCheckRequest,
)
from app.services.headers import SSRFBlockedError, UpstreamFetchError, run_headers_audit
from app.services.ssrf import check_ssrf

router = APIRouter(prefix="/v1/url", tags=["URL Security"])


def _get_deps(request: Request) -> tuple[str, Settings, RedisCacheClient]:
    request_id = getattr(request.state, "request_id", "-")
    settings: Settings = request.app.state.settings
    cache: RedisCacheClient = request.app.state.cache
    return request_id, settings, cache


@router.post(
    "/ssrf-check",
    response_model=APIResponse[SSRFCheckData],
    summary="Validate a URL against SSRF, IP obfuscation, private/metadata CIDRs, and unsafe redirects",
)
async def ssrf_check_endpoint(body: SSRFCheckRequest, request: Request) -> APIResponse[SSRFCheckData]:
    request_id, settings, cache = _get_deps(request)
    ttl = settings.cache_ttl_ssrf_seconds
    cache_key = cache.make_key(
        "ssrf",
        {
            "url": body.url,
            "follow_redirects": body.follow_redirects,
            "max_hops": body.max_hops,
        },
    )

    cached_entry = await cache.get_json(cache_key)
    if isinstance(cached_entry, dict) and "data" in cached_entry:
        return APIResponse[SSRFCheckData](
            request_id=request_id,
            cached=True,
            cache_ttl_seconds=ttl,
            data=SSRFCheckData.model_validate(cached_entry["data"]),
            warnings=list(cached_entry.get("warnings", [])),
        )

    data, warnings = await check_ssrf(
        body.url,
        follow_redirects=body.follow_redirects,
        max_hops=body.max_hops,
        dns_timeout_seconds=settings.dns_timeout_seconds,
        http_timeout_seconds=settings.http_timeout_seconds,
        user_agent=settings.user_agent,
    )

    await cache.set_json(
        cache_key,
        {"data": data.model_dump(), "warnings": warnings},
        ttl,
    )

    return APIResponse[SSRFCheckData](
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=ttl,
        data=data,
        warnings=warnings,
    )


@router.post(
    "/headers-audit",
    response_model=APIResponse[HeadersAuditData],
    summary="Audit HTTP security headers and TLS metadata with mandatory SSRF pre-checks",
)
async def headers_audit_endpoint(
    body: HeadersAuditRequest,
    request: Request,
) -> APIResponse[HeadersAuditData] | JSONResponse:
    request_id, settings, cache = _get_deps(request)
    ttl = settings.cache_ttl_headers_seconds
    cache_key = cache.make_key("headers_audit", {"url": body.url})

    cached_entry = await cache.get_json(cache_key)
    if isinstance(cached_entry, dict) and "data" in cached_entry:
        return APIResponse[HeadersAuditData](
            request_id=request_id,
            cached=True,
            cache_ttl_seconds=ttl,
            data=HeadersAuditData.model_validate(cached_entry["data"]),
            warnings=list(cached_entry.get("warnings", [])),
        )

    try:
        data, warnings = await run_headers_audit(
            body.url,
            dns_timeout_seconds=settings.dns_timeout_seconds,
            http_timeout_seconds=settings.http_timeout_seconds,
            tls_timeout_seconds=settings.tls_timeout_seconds,
            user_agent=settings.user_agent,
        )
    except SSRFBlockedError as exc:
        err = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code="SSRF_BLOCKED",
                message=str(exc),
                details={
                    "url": exc.url,
                    "blocked_reasons": exc.blocked_reasons,
                    "resolved_ips": exc.resolved_ips,
                },
            ),
        )
        return JSONResponse(status_code=400, content=err.model_dump())
    except UpstreamFetchError as exc:
        err = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code="UPSTREAM_FETCH_FAILED",
                message=str(exc),
            ),
        )
        return JSONResponse(status_code=502, content=err.model_dump())

    await cache.set_json(
        cache_key,
        {"data": data.model_dump(), "warnings": warnings},
        ttl,
    )

    return APIResponse[HeadersAuditData](
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=ttl,
        data=data,
        warnings=warnings,
    )
