"""
Small in-memory fixed-window rate limiter.

This is deliberately dependency-free and per-process: it blunts credential
stuffing against /auth/login and runaway agents against /ingest for a
single-instance deployment. It is not a distributed limiter; behind
multiple workers or replicas each process keeps its own counters, so a
shared store (for example Redis) would be the next step at that scale.
"""
import threading
import time
from collections import defaultdict

from fastapi import HTTPException, Request, status

from app.config import settings

WINDOW_SECONDS = 60

_lock = threading.Lock()
_buckets: dict[tuple[str, str], list[float]] = defaultdict(list)


def _check(bucket: str, client_ip: str, limit: int) -> None:
    now = time.monotonic()
    key = (bucket, client_ip)
    with _lock:
        # Bound memory: buckets for IPs that never come back would
        # otherwise accumulate for the life of the process. Sweep the
        # stale ones once the table grows past a generous size.
        if len(_buckets) > 10_000:
            stale = [
                k
                for k, v in _buckets.items()
                if not v or now - v[-1] >= WINDOW_SECONDS
            ]
            for k in stale:
                del _buckets[k]
        hits = [t for t in _buckets[key] if now - t < WINDOW_SECONDS]
        if len(hits) >= limit:
            _buckets[key] = hits
            retry_after = max(1, int(WINDOW_SECONDS - (now - hits[0])) + 1)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests, slow down",
                headers={"Retry-After": str(retry_after)},
            )
        hits.append(now)
        _buckets[key] = hits


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit_login(request: Request) -> None:
    _check("login", _client_ip(request), settings.login_rate_limit_per_minute)


def rate_limit_ingest(request: Request) -> None:
    _check("ingest", _client_ip(request), settings.ingest_rate_limit_per_minute)


def reset_rate_limits() -> None:
    """Clear all counters. Used by tests; harmless in production code paths."""
    with _lock:
        _buckets.clear()
