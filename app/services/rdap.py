"""Lightweight, cached, best-effort RDAP domain registration lookup helper."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from app.cache.redis_client import RedisCacheClient
from app.logging_config import log_event

logger = logging.getLogger(__name__)

RDAP_BASE_URL = "https://rdap.org/domain"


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
                        delta_days = (reference_now - dt).days
                        domain_age_days = max(0, delta_days)
                        break

    registrar = _extract_registrar(payload)
    return RDAPInfo(
        domain_age_days=domain_age_days,
        registered_at=registered_at,
        registrar=registrar,
    )


def _parse_iso_datetime(value: str) -> datetime | None:
    candidate = value
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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
        normalized_roles = {str(r).strip().lower() for r in roles}
        if "registrar" not in normalized_roles:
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


async def fetch_rdap_info(
    domain: str,
    *,
    cache: RedisCacheClient | None = None,
    cache_ttl_seconds: int = 86400,
    timeout_seconds: float = 4.0,
    user_agent: str = "PerimeterReliabilityAPI/1.0",
    http_client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
) -> tuple[RDAPInfo | None, list[str]]:
    """Query public RDAP for domain age and registrar with caching and graceful degradation."""
    normalized = domain.strip().lower().rstrip(".")
    warnings: list[str] = []

    cache_key = cache.make_key("rdap", normalized) if cache else None
    if cache and cache_key:
        cached_val = await cache.get_json(cache_key)
        if isinstance(cached_val, dict):
            if cached_val.get("_unavailable"):
                warnings.append(str(cached_val.get("warning", "RDAP lookup unavailable.")))
                return None, warnings
            return (
                RDAPInfo(
                    domain_age_days=cached_val.get("domain_age_days"),
                    registered_at=cached_val.get("registered_at"),
                    registrar=cached_val.get("registrar"),
                ),
                warnings,
            )

    url = f"{RDAP_BASE_URL}/{normalized}"
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=True,
        max_redirects=5,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": user_agent,
        },
    )

    try:
        response = await client.get(url)
        if response.status_code == 429:
            warning = f"RDAP rate-limited for domain '{normalized}' (HTTP 429); domain age omitted."
            warnings.append(warning)
            return None, warnings
        if response.status_code == 404:
            warning = f"RDAP record not found for domain '{normalized}' (HTTP 404); domain age omitted."
            warnings.append(warning)
            if cache and cache_key:
                await cache.set_json(cache_key, {"_unavailable": True, "warning": warning}, min(cache_ttl_seconds, 3600))
            return None, warnings
        if response.status_code >= 400:
            warning = f"RDAP lookup failed for domain '{normalized}' (HTTP {response.status_code}); domain age omitted."
            warnings.append(warning)
            return None, warnings

        payload = response.json()
        if not isinstance(payload, dict):
            warnings.append(f"RDAP returned unexpected payload format for '{normalized}'.")
            return None, warnings

        info = parse_rdap_payload(payload, now=now)
        if cache and cache_key:
            await cache.set_json(
                cache_key,
                {
                    "domain_age_days": info.domain_age_days,
                    "registered_at": info.registered_at,
                    "registrar": info.registrar,
                },
                cache_ttl_seconds,
            )
        return info, warnings
    except (httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
        log_event(logger, logging.WARNING, "RDAP lookup degraded", domain=normalized, error=str(exc))
        warnings.append(f"RDAP lookup unavailable for '{normalized}'; domain age omitted.")
        return None, warnings
    finally:
        if owns_client:
            await client.aclose()
