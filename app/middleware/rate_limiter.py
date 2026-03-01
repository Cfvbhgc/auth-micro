"""
Redis-based sliding-window rate limiter.

Limits requests per IP address using a simple counter with TTL.
Applied to auth-sensitive endpoints to prevent brute-force attacks.
"""

from fastapi import HTTPException, Request, status
from redis import asyncio as aioredis

from app.config import settings

# Lazy-initialized Redis connection
_redis: aioredis.Redis | None = None


async def get_redis() -> aioredis.Redis:
    """Return (and cache) an async Redis connection."""
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis


async def close_redis() -> None:
    """Close the Redis connection pool on shutdown."""
    global _redis
    if _redis is not None:
        await _redis.close()
        _redis = None


async def rate_limit_check(request: Request) -> None:
    """
    FastAPI dependency that enforces per-IP rate limiting.

    Uses a simple Redis INCR + EXPIRE pattern:
    - Key: rate_limit:<client_ip>
    - If count exceeds the limit within the window, return 429.

    This is intentionally simple. A production system might use a
    sliding-window log or token-bucket algorithm instead.
    """
    redis = await get_redis()

    client_ip = request.client.host if request.client else "unknown"
    key = f"rate_limit:{client_ip}"

    current = await redis.get(key)

    if current is not None and int(current) >= settings.RATE_LIMIT_REQUESTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Try again in {settings.RATE_LIMIT_WINDOW_SECONDS} seconds.",
        )

    pipe = redis.pipeline()
    pipe.incr(key)
    pipe.expire(key, settings.RATE_LIMIT_WINDOW_SECONDS)
    await pipe.execute()
