"""RapidAPI Gateway X-RapidAPI-Proxy-Secret enforcement middleware.

- Constant-time comparison on raw UTF-8 bytes (never ``str``), so non-ASCII header values
  produce a clean 403 instead of a ``TypeError`` / 500 (C3).
- Fail-closed: only ``/health`` and (when explicitly enabled) docs routes are public. There is
  no OPTIONS exemption (P6). Paths are matched exactly, so ``/health/`` or ``/HEALTH`` still
  require the secret.
- Runs BEFORE body buffering so unauthenticated traffic never costs body reads (C8).
"""

from __future__ import annotations

import hmac
import logging
from typing import Callable

from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import Settings, get_settings
from app.logging_config import log_event
from app.middleware._responses import get_header, send_json_error

logger = logging.getLogger(__name__)

PROXY_SECRET_HEADER = b"x-rapidapi-proxy-secret"
PUBLIC_PATHS = frozenset({"/health"})
DOCS_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"})


def secret_matches(provided: bytes | None, expected: str | None) -> bool:
    """Constant-time comparison of raw header bytes against the configured secret."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected.encode("utf-8"))


class ProxySecretMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        settings_provider: Callable[[], Settings] = get_settings,
    ) -> None:
        self.app = app
        self._settings_provider = settings_provider

    @staticmethod
    def _is_public(path: str, settings: Settings) -> bool:
        if path in PUBLIC_PATHS:
            return True
        return settings.docs_enabled and path in DOCS_PATHS

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = self._settings_provider()
        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        state = scope.setdefault("state", {})
        request_id = state.get("request_id", "-")

        provided = get_header(scope, PROXY_SECRET_HEADER)
        expected = settings.rapidapi_proxy_secret
        valid = secret_matches(provided, expected)
        state["authenticated"] = bool(valid or settings.proxy_secret_bypass_active)

        if self._is_public(path, settings) or settings.proxy_secret_bypass_active:
            await self.app(scope, receive, send)
            return

        if not provided:
            log_event(logger, logging.WARNING, "Missing X-RapidAPI-Proxy-Secret header",
                      path=path, method=method, status_code=401)
            await send_json_error(send, status_code=401, request_id=request_id,
                                  code="MISSING_PROXY_SECRET",
                                  message="Missing required X-RapidAPI-Proxy-Secret header.")
            return

        if not expected:
            log_event(logger, logging.ERROR, "RAPIDAPI_PROXY_SECRET is not configured",
                      path=path, method=method, status_code=503)
            await send_json_error(send, status_code=503, request_id=request_id,
                                  code="PROXY_SECRET_NOT_CONFIGURED",
                                  message="Gateway authentication is not configured on the server.")
            return

        if not valid:
            log_event(logger, logging.WARNING, "Invalid X-RapidAPI-Proxy-Secret header",
                      path=path, method=method, status_code=403)
            await send_json_error(send, status_code=403, request_id=request_id,
                                  code="INVALID_PROXY_SECRET",
                                  message="Invalid X-RapidAPI-Proxy-Secret header.")
            return

        await self.app(scope, receive, send)
