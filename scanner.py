from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
import tempfile
import requests

logger = logging.getLogger("truepos.scanner")

CACHE_FILE = "vuln_cache.json"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
NAMED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class ScannerUpstreamError(Exception):
    """Raised when the upstream vulnerability service fails."""


def load_cache() -> dict:
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def save_cache(cache: dict) -> None:
    cache_dir = os.path.dirname(os.path.abspath(CACHE_FILE))
    fd, tmp_path = tempfile.mkstemp(dir=cache_dir, prefix=".vuln_cache_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cache, f)
        os.replace(tmp_path, CACHE_FILE)
    except OSError:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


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


def _fetch_osv_vuln_details(vuln_id: str) -> dict:
    """Fetches full advisory details for a single OSV ID."""
    response = requests.get(OSV_VULN_URL.format(vuln_id=vuln_id), timeout=10)
    response.raise_for_status()
    return response.json()


def get_vulns_batch_from_osv(packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
    """Fetches and deduplicates vulnerabilities for multiple (package, version) pairs via OSV batch API."""
    unique_packages = list(dict.fromkeys((pkg.lower(), ver) for pkg, ver in packages))
    if not unique_packages:
        return {}

    cache = load_cache()
    results: dict[tuple[str, str], list[dict]] = {}
    uncached: list[tuple[str, str]] = []

    for pkg, ver in unique_packages:
        cache_key = f"osv2:{pkg}:{ver}"
        if cache_key in cache:
            logger.debug("Cache hit for %s", cache_key)
            results[(pkg, ver)] = cache[cache_key]
        else:
            uncached.append((pkg, ver))

    if not uncached:
        return results

    logger.info("Batch querying OSV.dev for %d package(s)", len(uncached))
    batch_payload = {
        "queries": [
            {"package": {"name": pkg, "ecosystem": "PyPI"}, "version": ver}
            for pkg, ver in uncached
        ]
    }

    try:
        batch_resp = requests.post(OSV_QUERYBATCH_URL, json=batch_payload, timeout=15)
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
            with ThreadPoolExecutor(max_workers=min(8, len(unique_ids))) as pool:
                for vuln_id, detail in zip(unique_ids, pool.map(_fetch_osv_vuln_details, unique_ids)):
                    details_by_id[vuln_id] = detail

        for (pkg, ver), item in zip(uncached, batch_results):
            raw_vulns = [
                details_by_id[v["id"]]
                for v in item.get("vulns", [])
                if v.get("id") in details_by_id
            ]
            deduped = _deduplicate_vulns(raw_vulns)
            results[(pkg, ver)] = deduped
            cache[f"osv2:{pkg}:{ver}"] = deduped

        save_cache(cache)
        return results

    except requests.RequestException as e:
        logger.exception("Error batch querying OSV.dev")
        raise ScannerUpstreamError("Failed to query upstream vulnerability service") from e


def get_vulns_from_osv(package_name: str, version: str) -> list[dict]:
    """Fetches vulnerabilities for a single PyPI package and version from OSV.dev."""
    pkg = package_name.lower()
    return get_vulns_batch_from_osv([(pkg, version)]).get((pkg, version), [])


def parse_pinned_requirements(text: str) -> list[tuple[str, str]]:
    """Extracts unique (package, version) pairs from pinned 'pkg==ver' lines."""
    packages: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        parts = line.split("==")
        if len(parts) == 2:
            lib_name = parts[0].strip().lower()
            version = parts[1].strip()
            if lib_name and version:
                packages.append((lib_name, version))
    return list(dict.fromkeys(packages))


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
            packages = parse_pinned_requirements(f.read())

        vulns_by_pkg = get_vulns_batch_from_osv(packages)
        for lib_name, version in packages:
            for v in vulns_by_pkg.get((lib_name, version), []):
                results.append(format_vuln_finding(lib_name, version, v))

    except ScannerUpstreamError as e:
        results.append({"error": str(e)})
    except Exception:
        logger.exception("Error scanning requirements file %s", filepath)
        results.append({"error": "Failed to scan requirements file"})

    return results
