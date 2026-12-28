"""Shared async DNS client returning three-state results.

``found`` | ``nxdomain_or_noanswer`` | ``error``

Only the first two are facts and may be cached or scored. ``error`` (timeouts, SERVFAIL,
no reachable nameservers) means "unknown" and must surface as a warning plus
``degraded=True`` instead of being treated as "no record" (C6).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

import dns.asyncresolver
import dns.exception
import dns.name
import dns.resolver

FALLBACK_NAMESERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class DNSStatus(str, Enum):
    FOUND = "found"
    NXDOMAIN_OR_NOANSWER = "nxdomain_or_noanswer"
    ERROR = "error"


@dataclass(frozen=True)
class DNSResult:
    status: DNSStatus
    records: tuple[str, ...] = ()
    error: str | None = None
    null_mx: bool = False

    @property
    def is_error(self) -> bool:
        return self.status is DNSStatus.ERROR

    @property
    def has_records(self) -> bool:
        return self.status is DNSStatus.FOUND and bool(self.records)


def dns_found(records: list[str] | tuple[str, ...], *, null_mx: bool = False) -> DNSResult:
    return DNSResult(DNSStatus.FOUND, tuple(records), None, null_mx)


def dns_nx(error: str | None = None) -> DNSResult:
    return DNSResult(DNSStatus.NXDOMAIN_OR_NOANSWER, (), error)


def dns_error(error: str) -> DNSResult:
    return DNSResult(DNSStatus.ERROR, (), error)


class DNSClientProtocol(Protocol):
    async def a_aaaa(self, name: str) -> DNSResult: ...

    async def mx(self, name: str) -> DNSResult: ...

    async def txt(self, name: str) -> DNSResult: ...


def build_default_resolver(timeout_seconds: float) -> dns.asyncresolver.Resolver:
    """Build the shared resolver ONCE (reads /etc/resolv.conf synchronously; call at startup)."""
    try:
        resolver = dns.asyncresolver.Resolver()
    except Exception:  # noqa: BLE001 - e.g. NoResolverConfiguration in minimal containers
        resolver = dns.asyncresolver.Resolver(configure=False)
    if not resolver.nameservers:
        resolver.nameservers = list(FALLBACK_NAMESERVERS)
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds
    resolver.cache = dns.resolver.LRUCache(4096)
    return resolver


_INVALID_NAME_ERRORS = (
    dns.name.EmptyLabel,
    dns.name.LabelTooLong,
    dns.name.NameTooLong,
    dns.name.BadEscape,
    dns.exception.SyntaxError,
)


def _parse_answer(rdtype: str, answer: Any) -> DNSResult:
    if rdtype == "MX":
        exchanges = [str(r.exchange).rstrip(".").lower() for r in answer]
        real = [e for e in exchanges if e]
        if exchanges and not real:
            return dns_found((), null_mx=True)  # RFC 7505 null MX
        return dns_found(real)
    if rdtype == "TXT":
        records: list[str] = []
        for rdata in answer:
            parts = getattr(rdata, "strings", None)
            if parts is not None:
                records.append(b"".join(parts).decode("utf-8", errors="replace"))
            else:
                records.append(rdata.to_text().strip('"'))
        return dns_found(records)
    return dns_found([rdata.to_text() for rdata in answer])


class DNSClient:
    """Concurrency-limited async DNS client sharing one resolver instance."""

    def __init__(
        self,
        *,
        resolver: dns.asyncresolver.Resolver,
        timeout_seconds: float = 2.5,
        concurrency: int = 8,
    ) -> None:
        self._resolver = resolver
        self._timeout = timeout_seconds
        self._semaphore = asyncio.Semaphore(concurrency)

    async def resolve(self, name: str, rdtype: str) -> DNSResult:
        async with self._semaphore:
            try:
                answer = await self._resolver.resolve(
                    name, rdtype, lifetime=self._timeout, search=False
                )
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.YXDOMAIN):
                return dns_nx()
            except _INVALID_NAME_ERRORS:
                return dns_nx("invalid_dns_name")
            except dns.exception.Timeout:
                return dns_error("timeout")
            except dns.resolver.NoNameservers:
                return dns_error("no_nameservers")
            except dns.exception.DNSException as exc:
                return dns_error(type(exc).__name__)
        return _parse_answer(rdtype, answer)

    async def a_aaaa(self, name: str) -> DNSResult:
        a_res, aaaa_res = await asyncio.gather(self.resolve(name, "A"), self.resolve(name, "AAAA"))
        return merge_address_results(a_res, aaaa_res)

    async def mx(self, name: str) -> DNSResult:
        return await self.resolve(name, "MX")

    async def txt(self, name: str) -> DNSResult:
        return await self.resolve(name, "TXT")


def merge_address_results(a_res: DNSResult, aaaa_res: DNSResult) -> DNSResult:
    records = list(a_res.records) + list(aaaa_res.records)
    if records:
        return dns_found(records)
    if a_res.is_error or aaaa_res.is_error:
        return dns_error(a_res.error or aaaa_res.error or "error")
    return dns_nx()
