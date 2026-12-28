"""Structured JSON logging with request_id propagation and secret redaction.

``configure_logging`` is called from the application lifespan (never at import time).
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
client_request_id_ctx: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "client_request_id", default=None
)

REDACTED_KEYS = frozenset(
    {
        "secret",
        "signature",
        "authorization",
        "x-rapidapi-proxy-secret",
        "x-rapidapi-key",
        "password",
        "token",
        "api_key",
        "payload",
    }
)


def _sanitize_value(key: str, value: Any) -> Any:
    if key.lower() in REDACTED_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _sanitize_value(str(k), v) for k, v in value.items()}
    return value


class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON for Render / cloud log drains."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", None) or request_id_ctx.get(),
            "message": record.getMessage(),
        }
        client_id = client_request_id_ctx.get()
        if client_id:
            payload["client_request_id"] = client_id

        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            for k, v in extra_fields.items():
                payload[k] = _sanitize_value(str(k), v)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str, ensure_ascii=True)


_CONFIGURED = False


def configure_logging(level: str = "INFO") -> None:
    """Configure root and uvicorn loggers to emit structured JSON (idempotent)."""
    global _CONFIGURED
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers = [handler]

    for name in ("uvicorn", "uvicorn.error"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers = [handler]
        uv_logger.propagate = False

    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _CONFIGURED = True


def log_event(logger: logging.Logger, level: int, message: str, **fields: Any) -> None:
    """Emit a structured log record with sanitized extra fields."""
    logger.log(level, message, extra={"extra_fields": fields})
