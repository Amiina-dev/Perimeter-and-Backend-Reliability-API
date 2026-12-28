"""URL security endpoints: /v1/url/ssrf-check and /v1/url/headers-audit."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.cache.cached_call import cached_call
from app.cache.redis_client import RedisCacheClient
from app.config import Settings
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail, STANDARD_ERRORS, error_responses
from app.schemas.url import (
    HeadersAuditData,
    HeadersAuditRequest,
    SSRFCheckData,
    SSRFCheckRequest,
)
from app.services.domain_utils import canonicalize_url
from app.services.headers import SSRFBlockedError, UpstreamFetchError, run_headers_audit
from app.services.ssrf import check_ssrf

router = APIRouter(prefix="/v1/url", tags=["URL Security"])


def _get_state(request: Request) -> tuple[str, Settings, RedisCacheClient]:
    request.app.state.ensure_initialized()
    request_id = getattr(request.state, "request_id", "-")
    return request_id, request.app.state.settings, request.app.state.cache


@router.post(
    "/ssrf-check",
    operation_id="ssrfCheck",
    response_model=APIResponse[SSRFCheckData],
    responses=error_responses(*STANDARD_ERRORS),
    summary="Validate a URL against SSRF, IP obfuscation, private/metadata CIDRs, and unsafe redirects",
)
async def ssrf_check_endpoint(body: SSRFCheckRequest, request: Request) -> APIResponse[SSRFCheckData]:
    request_id, settings, cache = _get_state(request)
    effective_hops = min(body.max_hops, settings.max_redirect_hops)

    return await cached_call(
        cache=cache,
        namespace="ssrf",
        key_payload={
            "url": canonicalize_url(body.url),
            "follow_redirects": body.follow_redirects,
            "max_hops": effective_hops,
        },
        ttl=settings.cache_ttl_ssrf_seconds,
        model=SSRFCheckData,
        request_id=request_id,
        compute=lambda: check_ssrf(
            body.url,
            follow_redirects=body.follow_redirects,
            max_hops=effective_hops,
            dns_client=request.app.state.dns_client,
            http_client=request.app.state.probe_client,
            dns_timeout_seconds=settings.dns_timeout_seconds,
            http_timeout_seconds=settings.http_read_timeout_seconds,
            deadline_seconds=settings.ssrf_deadline_seconds,
            allowed_ports=settings.allowed_outbound_ports,
            user_agent=settings.user_agent,
        ),
    )


@router.post(
    "/headers-audit",
    operation_id="headersAudit",
    response_model=APIResponse[HeadersAuditData],
    responses=error_responses(*STANDARD_ERRORS, 502),
    summary="Audit HTTP security headers and TLS metadata with mandatory SSRF pre-checks",
)
async def headers_audit_endpoint(
    body: HeadersAuditRequest,
    request: Request,
) -> APIResponse[HeadersAuditData] | JSONResponse:
    request_id, settings, cache = _get_state(request)

    try:
        return await cached_call(
            cache=cache,
            namespace="headers_audit",
            key_payload={"url": canonicalize_url(body.url)},
            ttl=settings.cache_ttl_headers_seconds,
            model=HeadersAuditData,
            request_id=request_id,
            compute=lambda: run_headers_audit(
                body.url,
                max_redirects=min(3, settings.max_redirect_hops),
                dns_client=request.app.state.dns_client,
                http_client=request.app.state.probe_client,
                insecure_http_client=request.app.state.insecure_probe_client,
                dns_timeout_seconds=settings.dns_timeout_seconds,
                http_timeout_seconds=settings.http_read_timeout_seconds,
                tls_timeout_seconds=settings.tls_timeout_seconds,
                deadline_seconds=settings.headers_deadline_seconds,
                allowed_ports=settings.allowed_outbound_ports,
                user_agent=settings.user_agent,
            ),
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
        return JSONResponse(status_code=400, content=err.model_dump(mode="json"))
    except UpstreamFetchError as exc:
        err = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code="UPSTREAM_FETCH_FAILED",
                message=str(exc),
            ),
        )
        return JSONResponse(status_code=502, content=err.model_dump(mode="json"))
