"""Innermost middleware: Content-Type allowlist, body size cap, and JSON depth guard.

Depth and size checks run on EVERY non-empty POST/PUT/PATCH body regardless of Content-Type
(C7). Bodies declaring a non-JSON media type are rejected with 415 before being read.
"""

from __future__ import annotations

from typing import Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.config import Settings, get_settings
from app.middleware._responses import get_header, send_json_error

BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


def measure_json_depth(raw_bytes: bytes, max_allowed: int) -> int:
    """Measure JSON structural nesting depth in O(n) without recursion (early exit)."""
    depth = 0
    max_depth = 0
    in_string = False
    escaped = False

    for byte in raw_bytes:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
            continue

        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > max_depth:
                max_depth = depth
                if max_depth > max_allowed:
                    return max_depth
        elif byte in (0x7D, 0x5D):  # } ]
            depth = max(0, depth - 1)

    return max_depth


def is_json_media_type(content_type: str) -> bool:
    media = content_type.split(";", 1)[0].strip().lower()
    if not media:
        return True  # FastAPI parses bodies without Content-Type as JSON
    return media == "application/json" or (media.startswith("application/") and media.endswith("+json"))


class BodyGuardMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        settings_provider: Callable[[], Settings] = get_settings,
    ) -> None:
        self.app = app
        self._settings_provider = settings_provider

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = self._settings_provider()
        request_id = scope.get("state", {}).get("request_id", "-")
        max_bytes = settings.max_request_body_bytes
        too_large_msg = f"Request body exceeds maximum allowed size of {max_bytes} bytes."

        content_length_raw = get_header(scope, b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii"))
                if content_length < 0:
                    raise ValueError
            except ValueError:
                await send_json_error(send, status_code=400, request_id=request_id,
                                      code="INVALID_CONTENT_LENGTH", message="Invalid Content-Length header.")
                return
            if content_length > max_bytes:
                await send_json_error(send, status_code=413, request_id=request_id,
                                      code="PAYLOAD_TOO_LARGE", message=too_large_msg)
                return

        method = scope.get("method", "GET").upper()
        if method not in BODY_METHODS:
            await self.app(scope, receive, send)
            return

        content_type = (get_header(scope, b"content-type") or b"").decode("latin-1", errors="ignore")
        if not is_json_media_type(content_type):
            await send_json_error(send, status_code=415, request_id=request_id,
                                  code="UNSUPPORTED_MEDIA_TYPE",
                                  message="Unsupported Content-Type; send application/json.")
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            chunk = event.get("body", b"")
            total += len(chunk)
            if total > max_bytes:
                await send_json_error(send, status_code=413, request_id=request_id,
                                      code="PAYLOAD_TOO_LARGE", message=too_large_msg)
                return
            if chunk:
                chunks.append(chunk)
            if not event.get("more_body", False):
                break

        body = b"".join(chunks)
        if body and measure_json_depth(body, settings.max_json_depth) > settings.max_json_depth:
            await send_json_error(send, status_code=400, request_id=request_id,
                                  code="JSON_DEPTH_EXCEEDED",
                                  message=f"JSON nesting depth exceeds maximum allowed depth of {settings.max_json_depth}.")
            return

        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)
