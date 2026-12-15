import asyncio
import json
import logging
import os
import sqlite3
import time

import httpx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

logger = logging.getLogger("truepos.scanner")

CACHE_DB = os.getenv("CACHE_DB", "vuln_cache.db")
CACHE_TTL_SECONDS = 21600  # 6 hours
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
MAX_CONCURRENT_OSV_REQUESTS = 10
NAMED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class ScannerUpstreamError(Exception):
    """Raised when the upstream vulnerability service fails."""


def _get_cache_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Opens a SQLite cache connection with WAL mode and ensures the schema exists."""
    conn = sqlite3.connect(db_path or CACHE_DB, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vuln_cache (
            package_name TEXT NOT NULL,
            version TEXT NOT NULL,
            vulns_json TEXT NOT NULL,
            cached_at REAL NOT NULL,
            PRIMARY KEY (package_name, version)
        )
        """
    )
    return conn


def get_cached_vulns_batch(
    packages: list[tuple[str, str]],
    *,
    now: float | None = None,
    db_path: str | None = None,
) -> dict[tuple[str, str], list[dict]]:
    """Looks up requested (package, version) pairs in SQLite, ignoring expired entries."""
    if not packages:
        return {}

    current_time = time.time() if now is None else now
    hits: dict[tuple[str, str], list[dict]] = {}
    conn = _get_cache_connection(db_path)
    try:
        for pkg, ver in packages:
            canonical = str(canonicalize_name(pkg))
            row = conn.execute(
                "SELECT vulns_json, cached_at FROM vuln_cache WHERE package_name = ? AND version = ?",
                (canonical, ver),
            ).fetchone()
            if row is None:
                continue
            vulns_json, cached_at = row
            if current_time - cached_at > CACHE_TTL_SECONDS:
                logger.debug("Cache expired for %s==%s", canonical, ver)
                continue
            try:
                hits[(canonical, ver)] = json.loads(vulns_json)
            except json.JSONDecodeError:
                logger.warning("Corrupt cache JSON for %s==%s; treating as miss", canonical, ver)
    finally:
        conn.close()

    return hits


def set_cached_vulns_batch(
    entries: dict[tuple[str, str], list[dict]],
    *,
    now: float | None = None,
    db_path: str | None = None,
) -> None:
    """Stores vulnerability lists in SQLite with the current Unix timestamp."""
    if not entries:
        return

    current_time = time.time() if now is None else now
    rows = [
        (str(canonicalize_name(pkg)), ver, json.dumps(vulns), current_time)
        for (pkg, ver), vulns in entries.items()
    ]
    conn = _get_cache_connection(db_path)
    try:
        with conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO vuln_cache (package_name, version, vulns_json, cached_at)
                VALUES (?, ?, ?, ?)
                """,
                rows,
            )
    finally:
        conn.close()


def _extract_osv_cve_id(vuln: dict) -> str:
    """Returns the CVE alias if available, otherwise the OSV advisory ID."""
    for alias in vuln.get("aliases", []):
        if alias.startswith("CVE-"):
            return alias
    return vuln.get("id", "Unknown")


def _extract_osv_severity(vuln: dict) -> str:
    """Extracts and normalizes severity from an OSV vulnerability entry."""
    db_severity = vuln.get("database_specific", {}).get("severity")
    if isinstance(db_severity, str) and db_severity.strip():
        normalized = db_severity.strip().upper()
        return "MEDIUM" if normalized == "MODERATE" else normalized
    severities = vuln.get("severity", [])
    if severities:
        return severities[0].get("score", "Unknown")
    return "Unknown"


def _severity_rank(severity: str) -> int:
    """Ranks named severities above raw CVSS vectors and Unknown."""
    if severity in NAMED_SEVERITIES:
        return 2
    if severity and severity != "Unknown":
        return 1
    return 0


def _deduplicate_vulns(raw_vulns: list[dict]) -> list[dict]:
    """Converts OSV entries and deduplicates advisories sharing the same CVE ID."""
    by_cve: dict[str, dict] = {}
    for vuln in raw_vulns:
        cve_id = _extract_osv_cve_id(vuln)
        entry = {
            "cve_id": cve_id,
            "description": vuln.get("summary") or vuln.get("details") or "No description",
            "severity": _extract_osv_severity(vuln),
        }
        existing = by_cve.get(cve_id)
        if existing is None:
            by_cve[cve_id] = entry
            continue
        if _severity_rank(entry["severity"]) > _severity_rank(existing["severity"]):
            by_cve[cve_id] = entry
    return list(by_cve.values())


async def _fetch_osv_vuln_details(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    vuln_id: str,
) -> dict:
    """Fetches full advisory details for a single OSV ID, bounded by a semaphore."""
    async with semaphore:
        response = await client.get(OSV_VULN_URL.format(vuln_id=vuln_id))
        response.raise_for_status()
        return response.json()


async def get_vulns_batch_from_osv(
    packages: list[tuple[str, str]],
    client: httpx.AsyncClient | None = None,
) -> dict[tuple[str, str], list[dict]]:
    """Fetches and deduplicates vulnerabilities for multiple (package, version) pairs via OSV batch API."""
    unique_packages = list(
        dict.fromkeys((str(canonicalize_name(pkg)), ver) for pkg, ver in packages)
    )
    if not unique_packages:
        return {}

    results = get_cached_vulns_batch(unique_packages)
    uncached = [pair for pair in unique_packages if pair not in results]

    if not uncached:
        return results

    logger.info("Batch querying OSV.dev for %d package(s)", len(uncached))
    batch_payload = {
        "queries": [
            {"package": {"name": pkg, "ecosystem": "PyPI"}, "version": ver}
            for pkg, ver in uncached
        ]
    }

    async def _query(active_client: httpx.AsyncClient) -> dict[tuple[str, str], list[dict]]:
        batch_resp = await active_client.post(OSV_QUERYBATCH_URL, json=batch_payload, timeout=15.0)
        batch_resp.raise_for_status()
        batch_results = batch_resp.json().get("results", [])

        unique_ids = list(
            dict.fromkeys(
                v["id"]
                for item in batch_results
                for v in item.get("vulns", [])
                if "id" in v
            )
        )

        details_by_id: dict[str, dict] = {}
        if unique_ids:
            semaphore = asyncio.Semaphore(MAX_CONCURRENT_OSV_REQUESTS)
            fetched = await asyncio.gather(
                *(_fetch_osv_vuln_details(active_client, semaphore, vid) for vid in unique_ids)
            )
            details_by_id = dict(zip(unique_ids, fetched))

        newly_cached: dict[tuple[str, str], list[dict]] = {}
        for (pkg, ver), item in zip(uncached, batch_results):
            raw_vulns = [
                details_by_id[v["id"]]
                for v in item.get("vulns", [])
                if v.get("id") in details_by_id
            ]
            deduped = _deduplicate_vulns(raw_vulns)
            results[(pkg, ver)] = deduped
            newly_cached[(pkg, ver)] = deduped

        set_cached_vulns_batch(newly_cached)
        return results

    try:
        if client is not None:
            return await _query(client)
        async with httpx.AsyncClient(timeout=10.0) as owned_client:
            return await _query(owned_client)
    except (httpx.HTTPError, ValueError) as e:
        logger.exception("Error batch querying OSV.dev")
        raise ScannerUpstreamError("Failed to query upstream vulnerability service") from e


async def get_vulns_from_osv(
    package_name: str,
    version: str,
    client: httpx.AsyncClient | None = None,
) -> list[dict]:
    """Fetches vulnerabilities for a single PyPI package and version from OSV.dev."""
    pkg = str(canonicalize_name(package_name))
    batch = await get_vulns_batch_from_osv([(pkg, version)], client=client)
    return batch.get((pkg, version), [])


def parse_requirements(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Parses requirements.txt into pinned (canonical_name, version) pairs and unscanned lines."""
    packages: list[tuple[str, str]] = []
    unscanned_lines: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        try:
            req = Requirement(line)
        except InvalidRequirement:
            unscanned_lines.append(line)
            continue

        if req.marker is not None and not req.marker.evaluate():
            continue

        canonical_name = str(canonicalize_name(req.name))
        specs = list(req.specifier)
        if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
            packages.append((canonical_name, specs[0].version))
        else:
            unscanned_lines.append(line)

    return list(dict.fromkeys(packages)), list(dict.fromkeys(unscanned_lines))


def parse_pinned_requirements(text: str) -> list[tuple[str, str]]:
    """Extracts unique pinned (canonical_name, version) pairs from requirements text."""
    packages, _ = parse_requirements(text)
    return packages


def format_vuln_finding(lib_name: str, version: str, v: dict) -> dict:
    """Formats a single vulnerability entry or error dict."""
    if "error" in v:
        return {"library": lib_name, "version": version, "error": v["error"]}
    desc = v.get("description", "")
    return {
        "library": lib_name,
        "version": version,
        "cve": v.get("cve_id", "Unknown"),
        "severity": v.get("severity", "Unknown"),
        "description": desc[:200] + "..." if len(desc) > 200 else desc,
    }


def scan_requirements(filepath: str) -> list[dict]:
    """Scans a requirements.txt file using OSV.dev batch API."""
    if not os.path.exists(filepath):
        return [{"error": f"File {filepath} not found"}]

    results = []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            packages, _ = parse_requirements(f.read())

        vulns_by_pkg = asyncio.run(get_vulns_batch_from_osv(packages))
        for lib_name, version in packages:
            for v in vulns_by_pkg.get((lib_name, version), []):
                results.append(format_vuln_finding(lib_name, version, v))

    except ScannerUpstreamError as e:
        results.append({"error": str(e)})
    except Exception:
        logger.exception("Error scanning requirements file %s", filepath)
        results.append({"error": "Failed to scan requirements file"})

    return results
