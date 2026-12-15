from collections import defaultdict, deque
from contextlib import asynccontextmanager
import logging
import os
import secrets
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
import httpx
from pydantic import BaseModel, Field
import redis.asyncio as aioredis
from redis.exceptions import RedisError
import uvicorn

from scanner import (
    ScannerUpstreamError,
    format_vuln_finding,
    get_vulns_batch_from_osv,
    parse_requirements,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("truepos.api")

RATE_LIMIT_MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "30"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
_rate_limit_buckets: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manages shared HTTP and optional Redis client lifecycles across requests."""
    redis_url = os.getenv("REDIS_URL", "").strip()
    redis_client = None
    if redis_url:
        redis_client = aioredis.from_url(redis_url, decode_responses=True)
    else:
        logger.warning("REDIS_URL is not configured; using single-process in-memory rate limiting")
    app.state.redis_client = redis_client

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            app.state.http_client = client
            yield
    finally:
        if redis_client is not None:
            close_fn = getattr(redis_client, "aclose", None) or getattr(redis_client, "close", None)
            if close_fn is not None:
                await close_fn()


app = FastAPI(
    title="TruePos Scanner",
    description="OSV-backed Vulnerability Scanner",
    lifespan=lifespan,
)


class FileUpload(BaseModel):
    content: str = Field(..., max_length=1_000_000)


def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Enforces X-API-Key authentication when API_KEY is configured."""
    expected_key = os.getenv("API_KEY")
    if not expected_key:
        return
    if not x_api_key or not secrets.compare_digest(x_api_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )


def get_client_ip(request: Request) -> str:
    """Resolves client IP, reading rightmost X-Forwarded-For entry when TRUSTED_PROXY is enabled."""
    trusted_proxy = os.getenv("TRUSTED_PROXY", "").strip().lower() in {"1", "true", "yes"}
    if trusted_proxy:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            ips = [ip.strip() for ip in forwarded_for.split(",") if ip.strip()]
            if ips:
                return ips[-1]
    return request.client.host if request.client else "unknown"


def _enforce_in_memory_rate_limit(client_ip: str) -> None:
    """Applies a single-process sliding-window rate limit."""
    now = time.monotonic()
    bucket = _rate_limit_buckets[client_ip]
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS

    while bucket and bucket[0] <= cutoff:
        bucket.popleft()

    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        logger.warning("Rate limit exceeded for %s", client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Try again later.",
        )

    bucket.append(now)


async def _enforce_redis_rate_limit(redis_client: aioredis.Redis, client_ip: str) -> None:
    """Applies a distributed sliding-window rate limit backed by Redis sorted sets."""
    key = f"truepos:rate_limit:{client_ip}"
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    member = f"{now}:{secrets.token_hex(4)}"

    async with redis_client.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key, "-inf", window_start)
        pipe.zcard(key)
        pipe.zadd(key, {member: now})
        pipe.expire(key, RATE_LIMIT_WINDOW_SECONDS)
        _, current_count, _, _ = await pipe.execute()

    if current_count >= RATE_LIMIT_MAX_REQUESTS:
        await redis_client.zrem(key, member)
        logger.warning("Distributed rate limit exceeded for %s", client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Try again later.",
        )


async def enforce_rate_limit(request: Request) -> None:
    """Applies a per-IP sliding-window rate limit (Redis when configured, in-memory fallback)."""
    client_ip = get_client_ip(request)
    redis_client = getattr(request.app.state, "redis_client", None)
    if redis_client is not None:
        try:
            await _enforce_redis_rate_limit(redis_client, client_ip)
            return
        except RedisError as exc:
            logger.warning("Redis rate limiter unavailable (%s); falling back to in-memory", exc)

    _enforce_in_memory_rate_limit(client_ip)


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/analyze", dependencies=[Depends(verify_api_key), Depends(enforce_rate_limit)])
async def analyze_vulnerabilities(payload: FileUpload, request: Request):
    packages, unscanned_lines = parse_requirements(payload.content)
    http_client = getattr(request.app.state, "http_client", None)
    try:
        vulns_by_pkg = await get_vulns_batch_from_osv(packages, client=http_client)
    except ScannerUpstreamError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream vulnerability service unavailable",
        ) from exc

    results = [
        format_vuln_finding(lib_name, version, v)
        for lib_name, version in packages
        for v in vulns_by_pkg.get((lib_name, version), [])
    ]

    logger.info(
        "Analyzed %d package(s); total_findings=%d; unscanned_lines=%d",
        len(packages),
        len(results),
        len(unscanned_lines),
    )
    return {
        "findings": results,
        "total_findings": len(results),
        "unscanned_lines": unscanned_lines,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
