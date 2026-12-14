# Snooping, Security & Readiness Report

## 1. Snooping Code Check

Reviewed [scanner.py](file:///C:/Users/Jaymit/Scope/scanner.py), [scope.py](file:///C:/Users/Jaymit/Scope/scope.py), [root scope.py](file:///C:/Users/Jaymit/scope.py), and [test_scope.py](file:///C:/Users/Jaymit/Scope/test_scope.py):

- **Malicious Snooping / Exfiltration:** None detected. None of the files execute shell commands (`subprocess`, `os.system`), use `eval`/`exec`, or harvest unrelated local files. Environment variable reads (`os.getenv` in [scope.py](file:///C:/Users/Jaymit/Scope/scope.py)) are limited to server configuration (`API_KEY`, `LOG_LEVEL`, `RATE_LIMIT_MAX_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS`).
- **Intentional Outbound Network Activity (`scanner.py`):** `get_vulns_batch_from_osv` and `_fetch_osv_vuln_details` send `POST https://api.osv.dev/v1/querybatch` and `GET https://api.osv.dev/v1/vulns/{vuln_id}` with scanned PyPI package names and versions.
- **Local Disk Write (`scanner.py`):** `save_cache` writes [vuln_cache.json](file:///C:/Users/Jaymit/Scope/vuln_cache.json) atomically in the working directory using `tempfile.mkstemp` and `os.replace`.

---

## 2. Fixes & Improvements Applied

### A. Accuracy & Performance (`scanner.py`)
1. **Switched from NVD `keywordSearch` to OSV.dev (PyPI):**
   - Eliminates false positives caused by substring CPE matching and incomplete string-based version comparisons.
2. **Batch Querying & Concurrent Advisory Fetches:**
   - Added `get_vulns_batch_from_osv` using `POST https://api.osv.dev/v1/querybatch` for all uncached `(package, version)` pairs in one request, followed by concurrent `GET /v1/vulns/{id}` fetches via `ThreadPoolExecutor` (up to 8 workers).
3. **Deduplication & Severity Normalization:**
   - Added `_deduplicate_vulns` to merge duplicate `GHSA`/`PYSEC` advisories sharing the same `CVE-*` ID, preferring named severities (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) over raw CVSS vectors or `Unknown`, and normalizing `MODERATE` → `MEDIUM`.
   - Added `parse_pinned_requirements` to strip inline `#` comments and deduplicate `(package, version)` inputs.

### B. API & Operational Hardening (`scope.py`, `scanner.py`, `test_scope.py`)
1. **Error Handling:** `get_vulns_from_osv` / `get_vulns_batch_from_osv` raise `ScannerUpstreamError` on `requests.RequestException`, and `POST /analyze` returns `502 Bad Gateway` without leaking raw exception strings.
2. **Health, Auth & Rate Limiting:** Added `GET /health`, optional `X-API-Key` authentication (`API_KEY` env var via `secrets.compare_digest`), per-IP sliding-window rate limiting (`429`), `1 MB` payload cap, structured `logging`, and atomic cache writes.
3. **Canonical Entrypoint & Tests:** Unified [root scope.py](file:///C:/Users/Jaymit/scope.py) to re-export `app` from [scope.py](file:///C:/Users/Jaymit/Scope/scope.py), and added 6 unit tests in [test_scope.py](file:///C:/Users/Jaymit/Scope/test_scope.py) (all passing).

---

## 3. Production Readiness & Remaining Gaps

**Status:** Ready for internal/staging or single-instance team use (with `API_KEY` configured).

1. **Cache TTL & Multi-Process Scaling (`scanner.py`):**
   - [vuln_cache.json](file:///C:/Users/Jaymit/Scope/vuln_cache.json) has no TTL/expiration (newly published CVEs won't appear for already-cached entries) and rewrites the full JSON file in memory; replace with a TTL-backed SQLite or Redis cache for multi-worker deployments.
2. **Requirements Parsing (`scanner.py`):**
   - `parse_pinned_requirements` only parses `pkg==ver`; extras (`pkg[extra]==1.0`), environment markers (`; python_version < "3.11"`), and range specifiers (`>=`, `~=`) are skipped.
3. **Proxy-Aware Rate Limiting & Packaging (`scope.py`):**
   - In-memory rate limiting is per-process and keys on `request.client.host` (needs trusted `X-Forwarded-For` handling or Redis behind a reverse proxy), and the project does not yet include a `requirements.txt`/`pyproject.toml` or `Dockerfile`.
