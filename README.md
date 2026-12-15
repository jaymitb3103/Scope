# TruePos Scanner

OSV-backed Python dependency vulnerability scanner built with FastAPI, `httpx`, `packaging`, and SQLite WAL caching.

## Endpoints

- `GET /health` — Health check (`{"status": "ok"}`).
- `POST /analyze` — Scans a `requirements.txt` payload against OSV.dev (PyPI), deduplicates advisories by `CVE-*` ID, caches results in SQLite for 6 hours, and reports unpinned/unparseable lines in `unscanned_lines`.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn scope:app --reload
```

Open `http://127.0.0.1:8000/docs` for interactive Swagger UI, or call `POST /analyze` with `curl`:

```bash
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-secret-key" \
  -d '{"content": "flask==2.0.1\nrequests>=2.31.0\n"}'
```

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `API_KEY` | unset | Enables `X-API-Key` authentication on `POST /analyze` when set. |
| `TRUSTED_PROXY` | unset | Set to `true` behind Nginx/Cloudflare/Railway to read client IP from `X-Forwarded-For`. |
| `REDIS_URL` | unset | Enables distributed sliding-window rate limiting across workers/replicas; falls back to in-memory if unset. |
| `RATE_LIMIT_MAX_REQUESTS` | `30` | Max requests per IP within the rate-limit window. |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding-window duration in seconds. |
| `CACHE_DB` | `vuln_cache.db` | Path to the SQLite WAL cache database. |
| `LOG_LEVEL` | `INFO` | Logging level. |

## Docker

```bash
docker build -t truepos-scanner .
docker run -p 8000:8000 -e API_KEY=your-secret-key -e TRUSTED_PROXY=true truepos-scanner
```
