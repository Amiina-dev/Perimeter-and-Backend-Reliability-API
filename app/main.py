"""FastAPI application factory and entrypoint for Perimeter & Reliability API."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.cache.redis_client import RedisCacheClient
from app.config import Settings, get_settings
from app.http_client import (
    build_probe_client,
    build_rdap_client,
    get_insecure_ssl_context,
    get_verified_ssl_context,
)
from app.logging_config import configure_logging, log_event
from app.middleware.body_guard import BodyGuardMiddleware
from app.middleware.proxy_secret import ProxySecretMiddleware
from app.middleware.request_id import RequestIdMiddleware
from app.routers import domain, email, url, webhook
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail, HealthData
from app.services.dns_client import DNSClient, DNSClientProtocol, build_default_resolver
from app.services.domain_utils import load_public_suffixes
from app.services.email_risk import load_disposable_domains

logger = logging.getLogger(__name__)


def _sanitize_validation_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip raw 'input' fields from validation errors so secrets/signatures are never echoed."""
    return [
        {
            "loc": err.get("loc"),
            "msg": err.get("msg"),
            "type": err.get("type"),
        }
        for err in errors
    ]


def create_app(
    settings: Settings | None = None,
    *,
    cache_client: RedisCacheClient | None = None,
    dns_client: DNSClientProtocol | None = None,
    probe_client: httpx.AsyncClient | None = None,
    insecure_probe_client: httpx.AsyncClient | None = None,
    rdap_client: httpx.AsyncClient | None = None,
    configure_app_logging: bool = True,
) -> FastAPI:
    """Create and configure the Perimeter & Reliability FastAPI application."""
    cfg = settings or get_settings()

    cache = cache_client or RedisCacheClient(
        cfg.redis_url,
        connect_timeout=cfg.redis_connect_timeout_seconds,
        socket_timeout=cfg.redis_socket_timeout_seconds,
        breaker_open_seconds=cfg.redis_breaker_open_seconds,
    )

    owns_cache = cache_client is None
    owns_probe = probe_client is None
    owns_insecure_probe = insecure_probe_client is None
    owns_rdap = rdap_client is None

    def _ensure_clients_initialized(target_app: FastAPI) -> None:
        """Lazily initialize shared resources when requests run without ASGI lifespan (e.g. unit tests)."""
        if getattr(target_app.state, "_initialized", False):
            return
        load_disposable_domains()
        load_public_suffixes()
        get_verified_ssl_context()
        get_insecure_ssl_context()

        target_app.state.dns_client = dns_client or DNSClient(
            resolver=build_default_resolver(cfg.dns_timeout_seconds),
            timeout_seconds=cfg.dns_timeout_seconds,
            concurrency=cfg.dns_concurrency,
        )
        target_app.state.probe_client = probe_client or build_probe_client(cfg, insecure=False)
        target_app.state.insecure_probe_client = insecure_probe_client or build_probe_client(cfg, insecure=True)
        target_app.state.rdap_client = rdap_client or build_rdap_client(cfg)
        target_app.state._initialized = True

    @asynccontextmanager
    async def lifespan(target_app: FastAPI):
        if configure_app_logging:
            configure_logging(cfg.log_level)
        _ensure_clients_initialized(target_app)
        if owns_cache:
            await cache.connect()
        yield
        if owns_cache:
            await cache.close()
        if owns_probe and getattr(target_app.state, "probe_client", None) is not None:
            await target_app.state.probe_client.aclose()
        if owns_insecure_probe and getattr(target_app.state, "insecure_probe_client", None) is not None:
            await target_app.state.insecure_probe_client.aclose()
        if owns_rdap and getattr(target_app.state, "rdap_client", None) is not None:
            await target_app.state.rdap_client.aclose()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Deterministic, zero-Playwright, zero-LLM-cost API for SSRF defense, "
            "HTTP security headers & TLS auditing, email risk scoring, "
            "domain authentication posture (SPF/DMARC/DKIM/RDAP), and constant-time webhook verification."
        ),
        docs_url="/docs" if cfg.docs_enabled else None,
        redoc_url="/redoc" if cfg.docs_enabled else None,
        openapi_url="/openapi.json" if cfg.docs_enabled else None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.cache = cache
    app.state.ensure_initialized = lambda: _ensure_clients_initialized(app)

    # Pre-bind explicitly injected clients immediately for tests using ASGITransport without lifespan
    if dns_client is not None:
        app.state.dns_client = dns_client
    if probe_client is not None:
        app.state.probe_client = probe_client
    if insecure_probe_client is not None:
        app.state.insecure_probe_client = insecure_probe_client
    if rdap_client is not None:
        app.state.rdap_client = rdap_client

    # Middleware order (Starlette wraps LIFO):
    # Innermost -> BodyGuardMiddleware (size/depth/Content-Type)
    # Middle    -> ProxySecretMiddleware (auth BEFORE body buffering)
    # Outermost -> RequestIdMiddleware (request_id + access logging on EVERY response)
    app.add_middleware(BodyGuardMiddleware, settings_provider=lambda: cfg)
    app.add_middleware(ProxySecretMiddleware, settings_provider=lambda: cfg)
    app.add_middleware(RequestIdMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        request_id = getattr(request.state, "request_id", "-")
        payload = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code="VALIDATION_ERROR",
                message="Request payload failed validation.",
                details=_sanitize_validation_errors(exc.errors()),
            ),
        )
        return JSONResponse(status_code=422, content=payload.model_dump(mode="json"))

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        request_id = getattr(request.state, "request_id", "-")
        payload = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
            ),
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump(mode="json"))

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = getattr(request.state, "request_id", "-")
        log_event(
            logger,
            logging.ERROR,
            "Unhandled internal exception",
            error_type=type(exc).__name__,
            path=request.url.path,
        )
        payload = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code="INTERNAL_SERVER_ERROR",
                message="An unexpected internal error occurred.",
            ),
        )
        return JSONResponse(status_code=500, content=payload.model_dump(mode="json"))

    @app.get(
        "/health",
        operation_id="healthCheck",
        response_model=APIResponse[HealthData],
        response_model_exclude_none=True,
        tags=["System"],
        summary="Service liveness and Redis cache health check",
    )
    async def health_endpoint(request: Request) -> APIResponse[HealthData]:
        request_id = getattr(request.state, "request_id", "-")
        authenticated = bool(getattr(request.state, "authenticated", False))
        redis_status = await app.state.cache.health_status()
        warnings = (
            ["Redis cache is currently unreachable; running in degraded fail-open mode."]
            if redis_status == "degraded"
            else []
        )
        if authenticated:
            health_data = HealthData(
                status="ok",
                redis=redis_status,
                service=cfg.app_name,
                version=cfg.app_version,
                environment=cfg.app_env,
            )
        else:
            health_data = HealthData(status="ok", redis=redis_status)

        return APIResponse[HealthData](
            request_id=request_id,
            cached=False,
            cache_ttl_seconds=0,
            data=health_data,
            warnings=warnings,
        )

    app.include_router(url.router)
    app.include_router(email.router)
    app.include_router(domain.router)
    app.include_router(webhook.router)

    return app


_DEFAULT_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazily construct default ``app`` for ``uvicorn app.main:app`` without import-time side effects."""
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
