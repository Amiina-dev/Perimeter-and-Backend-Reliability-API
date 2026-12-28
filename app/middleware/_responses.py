"""Shared raw-ASGI JSON error response helper used by all middleware."""

from __future__ import annotations

import json
from typing import Any

from starlette.types import Send

from app.schemas.common import APIErrorResponse, ErrorDetail


async def send_json_error(
    send: Send,
    *,
    status_code: int,
    request_id: str,
    code: str,
    message: str,
    details: Any | None = None,
) -> None:
    """Send an envelope-shaped JSON error response directly over ASGI."""
    payload = APIErrorResponse(
        request_id=request_id,
        error=ErrorDetail(code=code, message=message, details=details),
    ).model_dump(mode="json")
    body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def get_header(scope: dict[str, Any], name: bytes) -> bytes | None:
    """Return the first raw header value matching ``name`` (lowercase bytes)."""
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return value
    return None
