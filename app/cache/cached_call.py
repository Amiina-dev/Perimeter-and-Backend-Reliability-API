"""Generic read-through cache helper producing the standard response envelope.

- Schema-versioned keys (via ``RedisCacheClient.make_key``).
- Accurate ``cache_ttl_seconds``: remaining lifetime on hits, stored TTL on misses (0 when the
  write was skipped or failed) (R7).
- Cached payloads that no longer validate against the current model are treated as a miss (R8).
- Degraded results (transient failures) are never cached (C6).
"""

from __future__ import annotations

import time
from typing import Any, Awaitable, Callable, TypeVar

from pydantic import BaseModel, ValidationError

from app.cache.redis_client import RedisCacheClient
from app.schemas.common import APIResponse
from app.services.result import ServiceResult

M = TypeVar("M", bound=BaseModel)


async def cached_call(
    *,
    cache: RedisCacheClient,
    namespace: str,
    key_payload: dict[str, Any] | str,
    ttl: int,
    model: type[M],
    compute: Callable[[], Awaitable[ServiceResult[M]]],
    request_id: str,
    clock: Callable[[], float] = time.time,
) -> APIResponse[M]:
    key = cache.make_key(namespace, key_payload)

    entry = await cache.get_json(key)
    if isinstance(entry, dict):
        try:
            data = model.model_validate(entry["data"])
            remaining = int(float(entry["expires_at"]) - clock())
            warnings = [str(w) for w in entry.get("warnings", [])]
        except (ValidationError, KeyError, TypeError, ValueError):
            remaining = 0
        if remaining > 0:
            return APIResponse[model](  # type: ignore[valid-type]
                request_id=request_id,
                cached=True,
                cache_ttl_seconds=remaining,
                data=data,
                warnings=warnings,
            )

    result = await compute()
    stored_ttl = 0
    if ttl > 0 and not result.degraded:
        stored = await cache.set_json(
            key,
            {
                "data": result.data.model_dump(mode="json"),
                "warnings": result.warnings,
                "expires_at": clock() + ttl,
            },
            ttl,
        )
        stored_ttl = ttl if stored else 0

    return APIResponse[model](  # type: ignore[valid-type]
        request_id=request_id,
        cached=False,
        cache_ttl_seconds=stored_ttl,
        data=result.data,
        warnings=result.warnings,
    )
