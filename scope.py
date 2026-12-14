from collections import defaultdict, deque
import logging
import os
import secrets
import time
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
import uvicorn

from scanner import (
    ScannerUpstreamError,
    format_vuln_finding,
    get_vulns_batch_from_osv,
    parse_pinned_requirements,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("truepos.api")

app = FastAPI(title="TruePos Scanner", description="OSV-backed Vulnerability Scanner")

RATE_LIMIT_MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "30"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
_rate_limit_buckets: dict[str, deque[float]] = defaultdict(deque)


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


def enforce_rate_limit(request: Request) -> None:
    """Applies a per-IP sliding-window rate limit."""
    client_ip = request.client.host if request.client else "unknown"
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


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/analyze", dependencies=[Depends(verify_api_key), Depends(enforce_rate_limit)])
def analyze_vulnerabilities(payload: FileUpload):
    packages = parse_pinned_requirements(payload.content)
    try:
        vulns_by_pkg = get_vulns_batch_from_osv(packages)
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

    logger.info("Analyzed %d package(s); total_findings=%d", len(packages), len(results))
    return {"findings": results, "total_findings": len(results)}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
