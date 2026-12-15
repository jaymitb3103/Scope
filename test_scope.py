import asyncio
import sqlite3

import httpx
import pytest
import respx

import scanner
import scope


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolates SQLite cache DB and rate-limit state for each test."""
    db_file = str(tmp_path / "test_vuln_cache.db")
    monkeypatch.setattr(scanner, "CACHE_DB", db_file)
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY", raising=False)
    scope._rate_limit_buckets.clear()
    yield db_file


@pytest.fixture
def osv_mock():
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        yield mock


@pytest.mark.asyncio
async def test_health_check():
    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_parse_requirements_extras_markers_canonicalization_and_unscanned():
    content = "\n".join(
        [
            "# comment line",
            "Flask==2.0.1 # inline comment",
            "my_pkg==1.0.0",
            "my-pkg==1.0.0",
            "uvicorn[standard]==0.30.0",
            'pywin32==306; python_version < "3.0"',
            'click==8.1.7; python_version >= "3.0"',
            "requests>=2.31.0",
            "django~=4.2",
            "numpy",
            "-r base.txt",
            "invalid === line === bad",
        ]
    )
    packages, unscanned = scanner.parse_requirements(content)
    assert packages == [
        ("flask", "2.0.1"),
        ("my-pkg", "1.0.0"),
        ("uvicorn", "0.30.0"),
        ("click", "8.1.7"),
    ]
    assert unscanned == [
        "requests>=2.31.0",
        "django~=4.2",
        "numpy",
        "-r base.txt",
        "invalid === line === bad",
    ]


@pytest.mark.asyncio
async def test_analyze_merges_duplicate_cves_and_reports_unscanned(osv_mock):
    batch_route = osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [
                            {"id": "PYSEC-2023-62"},
                            {"id": "GHSA-m2qf-hxjv-5gpq"},
                        ]
                    }
                ]
            },
        )
    )
    osv_mock.get(scanner.OSV_VULN_URL.format(vuln_id="PYSEC-2023-62")).mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "PYSEC-2023-62",
                "aliases": ["CVE-2023-30861"],
                "details": "Long details",
            },
        )
    )
    osv_mock.get(scanner.OSV_VULN_URL.format(vuln_id="GHSA-m2qf-hxjv-5gpq")).mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-m2qf-hxjv-5gpq",
                "aliases": ["CVE-2023-30861"],
                "summary": "Short summary",
                "database_specific": {"severity": "HIGH"},
            },
        )
    )

    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/analyze",
                json={"content": "Flask==2.0.1\nrequests>=2.31.0\ninvalid === line === bad\n"},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["total_findings"] == 1
            assert data["findings"][0]["library"] == "flask"
            assert data["findings"][0]["cve"] == "CVE-2023-30861"
            assert data["findings"][0]["severity"] == "HIGH"
            assert data["unscanned_lines"] == ["requests>=2.31.0", "invalid === line === bad"]
            assert batch_route.call_count == 1

            # Second call with different casing should hit SQLite cache
            resp2 = await client.post("/analyze", json={"content": "flask==2.0.1\n"})
            assert resp2.status_code == 200
            assert resp2.json()["total_findings"] == 1
            assert batch_route.call_count == 1


def test_sqlite_cache_wal_and_ttl_expiration(isolated_env, osv_mock, monkeypatch):
    base_time = 1_700_000_000.0
    monkeypatch.setattr(scanner.time, "time", lambda: base_time)

    batch_route = osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )

    asyncio.run(scanner.get_vulns_batch_from_osv([("My_Pkg", "1.0.0")]))
    assert batch_route.call_count == 1

    conn = sqlite3.connect(isolated_env)
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()
    assert mode.lower() == "wal"

    # Within 6-hour TTL -> cache hit
    monkeypatch.setattr(scanner.time, "time", lambda: base_time + 21600)
    asyncio.run(scanner.get_vulns_batch_from_osv([("my-pkg", "1.0.0")]))
    assert batch_route.call_count == 1

    # Past 6-hour TTL -> cache miss, re-queries OSV
    monkeypatch.setattr(scanner.time, "time", lambda: base_time + 21601)
    asyncio.run(scanner.get_vulns_batch_from_osv([("my-pkg", "1.0.0")]))
    assert batch_route.call_count == 2


@pytest.mark.asyncio
async def test_analyze_upstream_500_returns_502(osv_mock):
    osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(500, text="Internal Server Error")
    )

    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/analyze", json={"content": "flask==2.0.1"})
    assert resp.status_code == 502
    assert resp.json()["detail"] == "Upstream vulnerability service unavailable"


@pytest.mark.asyncio
async def test_api_key_enforced_when_configured(osv_mock, monkeypatch):
    monkeypatch.setenv("API_KEY", "secret-token")
    osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )

    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            missing = await client.post("/analyze", json={"content": "flask==2.0.1"})
            assert missing.status_code == 401

            wrong = await client.post(
                "/analyze",
                json={"content": "flask==2.0.1"},
                headers={"X-API-Key": "wrong"},
            )
            assert wrong.status_code == 401

            ok = await client.post(
                "/analyze",
                json={"content": "flask==2.0.1"},
                headers={"X-API-Key": "secret-token"},
            )
            assert ok.status_code == 200


@pytest.mark.asyncio
async def test_rate_limit_429_and_trusted_proxy_headers(osv_mock, monkeypatch):
    monkeypatch.setattr(scope, "RATE_LIMIT_MAX_REQUESTS", 2)
    osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )

    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            # Without TRUSTED_PROXY, X-Forwarded-For is ignored; all requests share client bucket
            assert (await client.post("/analyze", json={"content": ""}, headers={"X-Forwarded-For": "1.1.1.1"})).status_code == 200
            assert (await client.post("/analyze", json={"content": ""}, headers={"X-Forwarded-For": "2.2.2.2"})).status_code == 200
            limited = await client.post("/analyze", json={"content": ""}, headers={"X-Forwarded-For": "3.3.3.3"})
            assert limited.status_code == 429

            # With TRUSTED_PROXY=true, rightmost X-Forwarded-For IP isolates each user
            scope._rate_limit_buckets.clear()
            monkeypatch.setenv("TRUSTED_PROXY", "true")

            assert (
                await client.post(
                    "/analyze",
                    json={"content": ""},
                    headers={"X-Forwarded-For": "spoofed, 203.0.113.10"},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/analyze",
                    json={"content": ""},
                    headers={"X-Forwarded-For": "spoofed, 203.0.113.10"},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/analyze",
                    json={"content": ""},
                    headers={"X-Forwarded-For": "spoofed, 203.0.113.10"},
                )
            ).status_code == 429

            # Different rightmost IP still has quota
            assert (
                await client.post(
                    "/analyze",
                    json={"content": ""},
                    headers={"X-Forwarded-For": "spoofed, 203.0.113.11"},
                )
            ).status_code == 200


def test_osv_vuln_detail_concurrency_capped_by_semaphore(osv_mock):
    vuln_ids = [f"OSV-2024-{i}" for i in range(25)]
    osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": vid} for vid in vuln_ids]}]},
        )
    )

    in_flight = 0
    max_in_flight = 0

    async def slow_vuln_handler(request):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        vid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json={"id": vid, "summary": f"Vuln {vid}"})

    osv_mock.get(url__regex=r"^https://api\.osv\.dev/v1/vulns/.*").mock(side_effect=slow_vuln_handler)

    results = asyncio.run(scanner.get_vulns_batch_from_osv([("flask", "2.0.1")]))
    assert len(results[("flask", "2.0.1")]) == 25
    assert max_in_flight <= scanner.MAX_CONCURRENT_OSV_REQUESTS


@pytest.mark.asyncio
async def test_redis_distributed_rate_limit(osv_mock, monkeypatch):
    monkeypatch.setattr(scope, "RATE_LIMIT_MAX_REQUESTS", 2)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    osv_mock.post(scanner.OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
    )

    zsets: dict[str, dict[str, float]] = {}

    class FakePipeline:
        def __init__(self):
            self.ops = []

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        def zremrangebyscore(self, key, _min_s, max_s):
            self.ops.append(("zremrangebyscore", key, max_s))

        def zcard(self, key):
            self.ops.append(("zcard", key))

        def zadd(self, key, mapping):
            self.ops.append(("zadd", key, mapping))

        def expire(self, key, ttl):
            self.ops.append(("expire", key, ttl))

        async def execute(self):
            results = []
            for op in self.ops:
                kind = op[0]
                if kind == "zremrangebyscore":
                    _, key, max_s = op
                    bucket = zsets.setdefault(key, {})
                    removed = [m for m, score in bucket.items() if score <= max_s]
                    for m in removed:
                        del bucket[m]
                    results.append(len(removed))
                elif kind == "zcard":
                    _, key = op
                    results.append(len(zsets.get(key, {})))
                elif kind == "zadd":
                    _, key, mapping = op
                    zsets.setdefault(key, {}).update(mapping)
                    results.append(len(mapping))
                elif kind == "expire":
                    results.append(True)
            return results

    class FakeRedis:
        def pipeline(self, transaction=True):
            return FakePipeline()

        async def zrem(self, key, member):
            return 1 if zsets.get(key, {}).pop(member, None) is not None else 0

        async def aclose(self):
            return None

    monkeypatch.setattr(scope.aioredis, "from_url", lambda *args, **kwargs: FakeRedis())

    async with scope.lifespan(scope.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scope.app),
            base_url="http://testserver",
        ) as client:
            assert (await client.post("/analyze", json={"content": ""})).status_code == 200
            assert (await client.post("/analyze", json={"content": ""})).status_code == 200
            assert (await client.post("/analyze", json={"content": ""})).status_code == 429

