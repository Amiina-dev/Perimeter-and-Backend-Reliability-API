"""Caching layer for Redis / Upstash with safe degradation.

Bump ``SCHEMA_VERSION`` whenever any cached response shape changes so that deploys never
serve stale shapes from Redis (R8).
"""

SCHEMA_VERSION = "v2"
KEY_PREFIX = f"perimeter:{SCHEMA_VERSION}"
