"""Lightweight, cached, streaming, best-effort RDAP domain registration lookup helper.

- Queries the registrable (organizational) domain via the bundled PSL snapshot (R11e).
- Streams the HTTP response with a strict byte cap (default 256 KB) and overall deadline (R11a, C4).
- Caches HTTP 429 honoring ``Retry-After`` (or ``rate_limit_cache_seconds``) and marks the result
  degraded so callers do not cache transient RDAP failures at the endpoint layer (R11b, C6).
- Emits an explicit warning when RDAP returns 200 without a registration date (R11c).
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from app.cache.redis_client import RedisCacheClient
from app.logging_config import log_event
from app.services.domain_utils import registrable_domain
from app.services.result import ServiceResult

logger = logging.getLogger(__name__)

DEFAULT_RDAP_BASE_URL = "https://rdap.org/domain"
DEFAULT_MAX_RDAP_BYTES = 262_144


@dataclass(frozen=True)
class RDAPInfo:
    domain_age_days: int | None
    registered_at: str | None
    registrar: str | None


def parse_rdap_payload(payload: dict[str, Any], *, now: datetime | None = None) -> RDAPInfo:
    """Extract registration date, age in days, and registrar name from an RDAP JSON object."""
    reference_now = now or datetime.now(timezone.utc)
    registered_at: str | None = None
    domain_age_days: int | None = None

    events = payload.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).strip().lower()
            if action in {"registration", "registered"}:
                raw_date = event.get("eventDate")
                if isinstance(raw_date, str) and raw_date.strip():
                    dt = _parse_iso_datetime(raw_date.strip())
                    if dt is not None:
                        registered_at = dt.isoformat()
                        domain_age_days = max(0, (reference_now - dt).days)
                        break

    registrar = _extract_registrar(payload)
    return RDAPInfo(
        domain_age_days=domain_age_days,
        registered_at=registered_at,
        registrar=registrar,
    )


def _parse_iso_datetime(value: str) -> datetime | None:
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_retry_after(header_val: str | None, default_seconds: int) -> int:
    if not header_val:
        return default_seconds
    text = header_val.strip()
    if text.isascii() and text.isdigit():
        return max(1, min(3600, int(text)))
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return max(1, min(3600, delta))
    except (TypeError, ValueError):
        return default_seconds


def _extract_registrar(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list):
            continue
        if "registrar" not in {str(r).strip().lower() for r in roles}:
            continue

        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for entry in vcard[1]:
                if (
                    isinstance(entry, list)
                    and len(entry) >= 4
                    and str(entry[0]).lower() == "fn"
                    and isinstance(entry[3], str)
                    and entry[3].strip()
                ):
                    return entry[3].strip()

        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()

    return None


async def _read_bounded_json(response: httpx.Response, max_bytes: int) -> dict[str, Any]:
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"RDAP response exceeded {max_bytes} bytes")
        chunks.append(chunk)
    parsed = json.loads(b"".join(chunks).decode("utf-8", errors="strict"))
    if not isinstance(parsed, dict):
        raise ValueError("RDAP response payload was not a JSON object")
    return parsed


async def fetch_rdap_info(
    domain: str,
    *,
    cache: RedisCacheClient | None = None,
    cache_ttl_seconds: int = 86400,
    not_found_cache_seconds: int = 3600,
    rate_limit_cache_seconds: int = 60,
    deadline_seconds: float = 5.0,
    max_response_bytes: int = DEFAULT_MAX_RDAP_BYTES,
    base_url: str = DEFAULT_RDAP_BASE_URL,
    user_agent: str = "PerimeterReliabilityAPI/1.1",
    http_client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
) -> ServiceResult[RDAPInfo | None]:
    """Query public RDAP for the registrable domain with streaming cap, caching, and graceful degradation."""
    query_domain = registrable_domain(domain.strip().lower().rstrip("."))
    warnings: list[str] = []

    cache_key = cache.make_key("rdap", query_domain) if cache else None
    if cache and cache_key:
        cached_val = await cache.get_json(cache_key)
        if isinstance(cached_val, dict):
            if cached_val.get("_unavailable"):
                warnings.append(str(cached_val.get("warning", "RDAP lookup unavailable.")))
                return ServiceResult(
                    data=None,
                    warnings=warnings,
                    degraded=bool(cached_val.get("_degraded", False)),
                )
            cached_warnings = [str(w) for w in cached_val.get("warnings", [])]
            return ServiceResult(
                data=RDAPInfo(
                    domain_age_days=cached_val.get("domain_age_days"),
                    registered_at=cached_val.get("registered_at"),
                    registrar=cached_val.get("registrar"),
                ),
                warnings=cached_warnings,
                degraded=False,
            )

    url = f"{base_url.rstrip('/')}/{query_domain}"
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        trust_env=False,
        timeout=httpx.Timeout(connect=3.0, read=deadline_seconds, write=3.0, pool=2.0),
        follow_redirects=True,
        max_redirects=3,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": user_agent,
        },
    )

    try:
        async with asyncio.timeout(deadline_seconds):
            async with client.stream("GET", url) as response:
                if response.status_code == 429:
                    retry_ttl = _parse_retry_after(
                        response.headers.get("retry-after"), rate_limit_cache_seconds
                    )
                    warning = f"RDAP rate-limited for domain '{query_domain}' (HTTP 429); domain age omitted."
                    warnings.append(warning)
                    if cache and cache_key:
                        await cache.set_json(
                            cache_key,
                            {"_unavailable": True, "_degraded": True, "warning": warning},
                            retry_ttl,
                        )
                    return ServiceResult(data=None, warnings=warnings, degraded=True)

                if response.status_code == 404:
                    warning = f"RDAP record not found for domain '{query_domain}' (HTTP 404); domain age omitted."
                    warnings.append(warning)
                    if cache and cache_key and not_found_cache_seconds > 0:
                        await cache.set_json(
                            cache_key,
                            {"_unavailable": True, "_degraded": False, "warning": warning},
                            min(cache_ttl_seconds, not_found_cache_seconds),
                        )
                    return ServiceResult(data=None, warnings=warnings, degraded=False)

                if response.status_code >= 400:
                    warning = (
                        f"RDAP lookup failed for domain '{query_domain}' "
                        f"(HTTP {response.status_code}); domain age omitted."
                    )
                    warnings.append(warning)
                    return ServiceResult(data=None, warnings=warnings, degraded=True)

                payload = await _read_bounded_json(response, max_response_bytes)

        info = parse_rdap_payload(payload, now=now)
        if info.domain_age_days is None:
            warnings.append(
                f"RDAP response for '{query_domain}' did not publish a registration date."
            )

        if cache and cache_key:
            await cache.set_json(
                cache_key,
                {
                    "domain_age_days": info.domain_age_days,
                    "registered_at": info.registered_at,
                    "registrar": info.registrar,
                    "warnings": warnings,
                },
                cache_ttl_seconds,
            )
        return ServiceResult(data=info, warnings=warnings, degraded=False)

    except (TimeoutError, httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
        log_event(
            logger,
            logging.WARNING,
            "RDAP lookup degraded",
            domain=query_domain,
            error_type=type(exc).__name__,
        )
        warnings.append(f"RDAP lookup unavailable for '{query_domain}'; domain age omitted.")
        return ServiceResult(data=None, warnings=warnings, degraded=True)
    finally:
        if owns_client:
            await client.aclose()
