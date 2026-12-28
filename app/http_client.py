"""Lifespan-managed outbound HTTP clients and shared SSL contexts.

All clients use ``trust_env=False`` so proxy env vars, ``SSL_CERT_FILE`` and ``~/.netrc`` can
never redirect traffic or leak credentials to attacker-chosen hosts (C5).
"""

from __future__ import annotations

import ssl
from functools import lru_cache

import certifi
import httpx

from app.config import Settings


@lru_cache(maxsize=1)
def get_verified_ssl_context() -> ssl.SSLContext:
    """Shared verifying SSL context (CA bundle loaded once, at startup)."""
    return ssl.create_default_context(cafile=certifi.where())


@lru_cache(maxsize=1)
def get_insecure_ssl_context() -> ssl.SSLContext:
    """Shared non-verifying context used ONLY to read headers/cert metadata after a verify failure."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_timeout(settings: Settings) -> httpx.Timeout:
    return httpx.Timeout(
        connect=settings.http_connect_timeout_seconds,
        read=settings.http_read_timeout_seconds,
        write=settings.http_write_timeout_seconds,
        pool=settings.http_pool_timeout_seconds,
    )


def build_limits(settings: Settings) -> httpx.Limits:
    return httpx.Limits(
        max_connections=settings.http_max_connections,
        max_keepalive_connections=settings.http_max_keepalive_connections,
    )


def build_probe_client(settings: Settings, *, insecure: bool = False) -> httpx.AsyncClient:
    """Client for SSRF-validated, IP-pinned probes. Never follows redirects automatically.

    Keepalive is disabled (``max_keepalive_connections=0``) so httpcore never reuses an
    IP-keyed TLS connection across distinct SNI hostnames sharing a CDN IP (avoids HTTP 421).
    """
    return httpx.AsyncClient(
        trust_env=False,
        follow_redirects=False,
        timeout=build_timeout(settings),
        limits=httpx.Limits(
            max_connections=settings.http_max_connections,
            max_keepalive_connections=0,
        ),
        verify=get_insecure_ssl_context() if insecure else get_verified_ssl_context(),
        headers={"User-Agent": settings.user_agent},
    )


def build_rdap_client(settings: Settings) -> httpx.AsyncClient:
    """Client for the trusted RDAP bootstrap (rdap.org redirects to registry servers)."""
    return httpx.AsyncClient(
        trust_env=False,
        follow_redirects=True,
        max_redirects=3,
        timeout=build_timeout(settings),
        limits=build_limits(settings),
        verify=get_verified_ssl_context(),
        headers={
            "User-Agent": settings.user_agent,
            "Accept": "application/rdap+json, application/json",
        },
    )
