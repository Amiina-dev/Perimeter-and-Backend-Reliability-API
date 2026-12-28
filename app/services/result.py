"""Shared service result container carrying data, warnings, and a degraded flag."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")


@dataclass
class ServiceResult(Generic[T]):
    """Result of a service computation.

    ``degraded`` is True when the result depends on a transient failure (DNS timeout,
    RDAP rate limit, deadline exceeded, ...). Degraded results are never cached.
    """

    data: T
    warnings: list[str] = field(default_factory=list)
    degraded: bool = False
