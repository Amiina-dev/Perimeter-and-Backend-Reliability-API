"""Shared host / domain / URL normalization helpers and Public Suffix List lookups."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import idna

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_LENIENT_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$"
)
DEFAULT_PORTS = {"http": 80, "https": 443}
PSL_PATH = Path(__file__).resolve().parent.parent / "data" / "public_suffix_list.dat"


def to_ascii_host(host: str) -> str:
    """Fold a hostname to lowercase ASCII (IDNA/UTS-46), matching what HTTP clients connect to.

    Raises ``ValueError`` for empty or invalid hostnames.
    """
    value = host.strip()
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise ValueError("Empty hostname.")

    if value.isascii():
        lowered = value.lower()
    else:
        try:
            lowered = idna.encode(value, uts46=True).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError) as exc:
            raise ValueError(f"Invalid internationalized hostname: {exc}") from exc
        if lowered.endswith("."):
            lowered = lowered[:-1]

    if not _LENIENT_HOST_RE.match(lowered):
        raise ValueError("Invalid hostname.")
    return lowered


def normalize_domain(raw_input: str) -> str:
    """Normalize a domain or URL: strip scheme/userinfo/path/port, lowercase, punycode-encode."""
    value = raw_input.strip()
    if not value:
        raise ValueError("Domain must not be empty.")

    if "://" in value:
        try:
            host = urlsplit(value).hostname or ""
        except ValueError as exc:
            raise ValueError(f"Invalid domain '{raw_input}'.") from exc
    else:
        host = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.rsplit("@", 1)[-1]
        if host.count(":") == 1:
            host = host.split(":", 1)[0]

    if not host or ".." in host or host.startswith("."):
        raise ValueError(f"Invalid domain '{raw_input}'.")

    try:
        ascii_domain = to_ascii_host(host)
    except ValueError as exc:
        raise ValueError(f"Invalid domain '{raw_input}'.") from exc

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain '{raw_input}' must include a top-level domain.")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid domain label '{label}' in '{raw_input}'.")
    tld = labels[-1]
    if len(tld) < 2 or (not tld.isalpha() and not tld.startswith("xn--")):
        raise ValueError(f"Invalid top-level domain '{tld}' in '{raw_input}'.")
    return ascii_domain


def canonicalize_url(url: str) -> str:
    """Canonical form for cache keys: lowercase scheme/host, drop default port & fragment."""
    try:
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return url.strip()
    if not scheme or not host:
        return url.strip()

    userinfo = parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc else ""
    host_part = f"[{host}]" if ":" in host else host
    if port is not None and port != DEFAULT_PORTS.get(scheme):
        host_part = f"{host_part}:{port}"
    return urlunsplit((scheme, f"{userinfo}{host_part}", parts.path or "/", parts.query, ""))


@lru_cache(maxsize=1)
def load_public_suffixes() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Load (rules, wildcard_bases, exceptions) from the bundled PSL snapshot."""
    rules: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()
    with PSL_PATH.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip().split(" ", 1)[0]
            if not line or line.startswith("//"):
                continue
            try:
                rule = idna.encode(line.lstrip("!*."), uts46=True).decode("ascii") if not line.isascii() else line.lower()
            except idna.IDNAError:
                continue
            if line.startswith("!"):
                exceptions.add(rule.lstrip("!"))
            elif line.startswith("*."):
                wildcards.add(rule[2:] if rule.startswith("*.") else rule)
            else:
                rules.add(rule)
    return frozenset(rules), frozenset(wildcards), frozenset(exceptions)


def public_suffix(domain: str) -> str:
    labels = domain.lower().strip(".").split(".")
    rules, wildcards, exceptions = load_public_suffixes()
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exceptions:
            return ".".join(labels[i + 1:])
        if candidate in rules:
            return candidate
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in wildcards:
            return candidate
    return labels[-1]


def registrable_domain(domain: str) -> str:
    """Return the registrable (organizational) domain, e.g. ``mail.example.co.uk`` -> ``example.co.uk``."""
    normalized = domain.lower().strip(".")
    labels = normalized.split(".")
    if len(labels) < 2:
        return normalized
    suffix_labels = public_suffix(normalized).count(".") + 1
    if suffix_labels >= len(labels):
        return normalized
    return ".".join(labels[-(suffix_labels + 1):])
