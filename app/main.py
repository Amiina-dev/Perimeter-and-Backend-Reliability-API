"""FastAPI application factory and entrypoint for Perimeter & Reliability API."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.cache.redis_client import RedisCacheClient
from app.config import Settings, get_settings
from app.logging_config import configure_logging, log_event
from app.middleware.proxy_secret import ProxySecretMiddleware
from app.middleware.request_guard import RequestGuardMiddleware
from app.routers import domain, email, url, webhook
from app.schemas.common import APIErrorResponse, APIResponse, ErrorDetail, HealthData

logger = logging.getLogger(__name__)


def _sanitize_validation_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip raw 'input' fields from validation errors so secrets/signatures are never echoed."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        sanitized.append(
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
        )
    return sanitized


def create_app(
    settings: Settings | None = None,
    cache_client: RedisCacheClient | None = None,
) -> FastAPI:
    """Create and configure the Perimeter & Reliability FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    cache = cache_client or RedisCacheClient(
        cfg.redis_url,
        connect_timeout=cfg.redis_connect_timeout_seconds,
        socket_timeout=cfg.redis_socket_timeout_seconds,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if cache_client is None:
            await cache.connect()
        yield
        if cache_client is None:
            await cache.close()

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

    # Middleware order: Starlette wraps LIFO, so add ProxySecret first, RequestGuard last (outermost).
    app.add_middleware(ProxySecretMiddleware, settings_provider=lambda: cfg)
    app.add_middleware(RequestGuardMiddleware, settings_provider=lambda: cfg)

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
        return JSONResponse(status_code=422, content=payload.model_dump())

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = getattr(request.state, "request_id", "-")
        payload = APIErrorResponse(
            request_id=request_id,
            error=ErrorDetail(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
            ),
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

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
        return JSONResponse(status_code=500, content=payload.model_dump())

    @app.get(
        "/health",
        response_model=APIResponse[HealthData],
        tags=["System"],
        summary="Service liveness and Redis cache health check",
    )
    async def health_endpoint(request: Request) -> APIResponse[HealthData]:
        request_id = getattr(request.state, "request_id", "-")
        redis_status = await app.state.cache.health_status()
        warnings = ["Redis cache is currently unreachable; running in degraded fail-open mode."] if redis_status == "degraded" else []
        return APIResponse[HealthData](
            request_id=request_id,
            cached=False,
            cache_ttl_seconds=0,
            data=HealthData(
                status="ok",
                service=cfg.app_name,
                version=cfg.app_version,
                environment=cfg.app_env,
                redis=redis_status,
            ),
            warnings=warnings,
        )

    app.include_router(url.router)
    app.include_router(email.router)
    app.include_router(domain.router)
    app.include_router(webhook.router)

    return app


app = create_app()
