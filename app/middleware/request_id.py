"""Outermost middleware: server-generated request_id, client request id capture, access logs.

The server ALWAYS generates its own ``request_id`` (UUID4). Incoming ``X-Request-ID`` or
``X-RapidAPI-Request-Id`` values are only kept as ``client_request_id`` so callers cannot
choose the identifiers that appear in server logs (P7).
"""

from __future__ import annotations

import logging
import re
import time
import uuid

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.logging_config import client_request_id_ctx, log_event, request_id_ctx
from app.middleware._responses import get_header

logger = logging.getLogger(__name__)

REQUEST_ID_HEADER = b"x-request-id"
CLIENT_REQUEST_ID_HEADER = b"x-client-request-id"
CLIENT_ID_SOURCE_HEADERS = (b"x-rapidapi-request-id", b"x-request-id")
SAFE_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _extract_client_request_id(scope: Scope) -> str | None:
    for header in CLIENT_ID_SOURCE_HEADERS:
        raw = get_header(scope, header)
        if not raw:
            continue
        value = raw.decode("ascii", errors="ignore").strip()
        if SAFE_CLIENT_ID_RE.match(value):
            return value
    return None


class RequestIdMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())
        client_request_id = _extract_client_request_id(scope)

        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["client_request_id"] = client_request_id

        rid_token = request_id_ctx.set(request_id)
        cid_token = client_request_id_ctx.set(client_request_id)

        start = time.perf_counter()
        status_code = 500
        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")

        async def send_with_ids(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in (REQUEST_ID_HEADER, CLIENT_REQUEST_ID_HEADER)
                ]
                headers.append((REQUEST_ID_HEADER, request_id.encode("ascii")))
                if client_request_id:
                    headers.append((CLIENT_REQUEST_ID_HEADER, client_request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_ids)
        finally:
            log_event(
                logger,
                logging.INFO,
                "http_request",
                method=method,
                path=path,
                status_code=status_code,
                duration_ms=round((time.perf_counter() - start) * 1000, 2),
            )
            request_id_ctx.reset(rid_token)
            client_request_id_ctx.reset(cid_token)
