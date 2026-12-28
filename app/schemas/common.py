"""Standardized API envelope, error models, and OpenAPI error-response helpers."""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class APIResponse(BaseModel, Generic[T]):
    """Standardized success response envelope."""

    ok: bool = True
    request_id: str
    cached: bool = False
    cache_ttl_seconds: int = Field(
        default=0,
        ge=0,
        description="Remaining cache lifetime for cached hits; TTL actually stored for live results (0 if not cached).",
    )
    data: T
    warnings: list[str] = Field(default_factory=list)


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any | None = None


class APIErrorResponse(BaseModel):
    """Standardized error response envelope (same top-level keys as APIResponse)."""

    ok: bool = False
    request_id: str
    cached: bool = False
    cache_ttl_seconds: int = 0
    data: None = None
    error: ErrorDetail
    warnings: list[str] = Field(default_factory=list)


class HealthData(BaseModel):
    status: str
    redis: str
    service: str | None = None
    version: str | None = None
    environment: str | None = None


_ERROR_DESCRIPTIONS: dict[int, str] = {
    400: "Bad request (SSRF-blocked target, invalid domain, malformed body, or JSON depth exceeded).",
    401: "Missing X-RapidAPI-Proxy-Secret header (request did not come through RapidAPI).",
    403: "Invalid X-RapidAPI-Proxy-Secret header.",
    404: "Route not found.",
    405: "Method not allowed.",
    413: "Request body exceeds the maximum allowed size.",
    415: "Unsupported Content-Type; send application/json.",
    422: "Request payload failed validation.",
    500: "Unexpected internal error.",
    502: "Upstream target could not be reached or exceeded the deadline.",
    503: "Gateway authentication is not configured on the server.",
}


def error_responses(*codes: int) -> dict[int | str, dict[str, Any]]:
    """Build a FastAPI ``responses=`` mapping documenting envelope-shaped error codes."""
    return {
        code: {"model": APIErrorResponse, "description": _ERROR_DESCRIPTIONS.get(code, "Error.")}
        for code in codes
    }


STANDARD_ERRORS = (400, 401, 403, 413, 415, 422, 500)
