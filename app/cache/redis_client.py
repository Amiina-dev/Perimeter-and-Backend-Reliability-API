"""Async Redis / Upstash cache client with short timeouts, a circuit breaker, and fail-open reads.

When any Redis operation fails the breaker opens for ``breaker_open_seconds``; while open,
every cache call returns immediately (no network I/O), so a dead Redis never adds latency to
requests (R6). ``/health`` reports ``degraded`` while the breaker is open.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any, Callable

from redis.asyncio import Redis

from app.cache import KEY_PREFIX
from app.logging_config import log_event

logger = logging.getLogger(__name__)


class RedisCacheClient:
    def __init__(
        self,
        redis_url: str | None,
        *,
        connect_timeout: float = 0.5,
        socket_timeout: float = 0.5,
        key_prefix: str = KEY_PREFIX,
        breaker_open_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._redis_url = (redis_url or "").strip() or None
        self._connect_timeout = connect_timeout
        self._socket_timeout = socket_timeout
        self._key_prefix = key_prefix
        self._breaker_open_seconds = breaker_open_seconds
        self._clock = clock
        self._open_until = 0.0
        self._client: Any | None = None

    # ----------------------------------------------------------------- breaker
    @property
    def configured(self) -> bool:
        return self._redis_url is not None

    @property
    def breaker_open(self) -> bool:
        return self._clock() < self._open_until

    def _trip(self, operation: str, exc: BaseException) -> None:
        already_open = self.breaker_open
        self._open_until = self._clock() + self._breaker_open_seconds
        if not already_open:
            log_event(
                logger,
                logging.WARNING,
                "Redis operation failed; opening circuit breaker",
                operation=operation,
                error_type=type(exc).__name__,
                breaker_open_seconds=self._breaker_open_seconds,
            )

    def _available(self) -> bool:
        return self._client is not None and not self.breaker_open

    # ------------------------------------------------------------- lifecycle
    async def connect(self) -> None:
        if not self._redis_url:
            log_event(logger, logging.INFO, "Redis URL not configured; cache disabled")
            return
        try:
            self._client = Redis.from_url(
                self._redis_url,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=self._connect_timeout,
                socket_timeout=self._socket_timeout,
                retry_on_timeout=False,
                health_check_interval=30,
            )
            await self._client.ping()
            log_event(logger, logging.INFO, "Connected to Redis cache")
        except Exception as exc:  # noqa: BLE001 - fail open on any Redis/network error
            self._trip("connect", exc)

    async def close(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception as exc:  # noqa: BLE001
                log_event(logger, logging.WARNING, "Error closing Redis client", error_type=type(exc).__name__)
            finally:
                self._client = None

    async def health_status(self) -> str:
        """Return 'connected', 'degraded', or 'disabled'."""
        if not self._redis_url:
            return "disabled"
        if not self._available():
            return "degraded"
        try:
            ok = await self._client.ping()  # type: ignore[union-attr]
            return "connected" if ok else "degraded"
        except Exception as exc:  # noqa: BLE001
            self._trip("ping", exc)
            return "degraded"

    # ------------------------------------------------------------------ keys
    def make_key(self, namespace: str, payload: dict[str, Any] | str) -> str:
        """Deterministic, schema-versioned, collision-resistant key (no raw PII stored)."""
        canonical = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        )
        digest = hashlib.sha256(f"{namespace}\x00{canonical}".encode("utf-8")).hexdigest()[:40]
        return f"{self._key_prefix}:{namespace}:{digest}"

    # ------------------------------------------------------------------- I/O
    async def get_json(self, key: str) -> Any | None:
        if not self._available():
            return None
        try:
            raw = await self._client.get(key)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            self._trip("get", exc)
            return None
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    async def set_json(self, key: str, value: Any, ttl_seconds: int) -> bool:
        if ttl_seconds <= 0 or not self._available():
            return False
        try:
            serialized = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError):
            return False
        try:
            await self._client.setex(key, ttl_seconds, serialized)  # type: ignore[union-attr]
            return True
        except Exception as exc:  # noqa: BLE001
            self._trip("set", exc)
            return False
