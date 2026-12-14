import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi import HTTPException

import scanner
import scope
from scanner import ScannerUpstreamError


class TestScopeAPI(unittest.TestCase):
    def setUp(self):
        scope._rate_limit_buckets.clear()

    def test_health_check(self):
        self.assertEqual(scope.health_check(), {"status": "ok"})

    @patch("scope.get_vulns_batch_from_osv")
    def test_analyze_success(self, mock_batch):
        mock_batch.return_value = {
            ("flask", "2.0.1"): [
                {"cve_id": "CVE-2023-30861", "description": "Session cookie issue", "severity": "HIGH"}
            ]
        }
        payload = scope.FileUpload(content="# comment\nflask==2.0.1 # inline\nflask==2.0.1\n")
        data = scope.analyze_vulnerabilities(payload)
        self.assertEqual(data["total_findings"], 1)
        self.assertEqual(data["findings"][0]["cve"], "CVE-2023-30861")
        mock_batch.assert_called_once_with([("flask", "2.0.1")])

    @patch("scope.get_vulns_batch_from_osv", side_effect=ScannerUpstreamError("upstream down"))
    def test_analyze_upstream_error_returns_502(self, _mock_batch):
        payload = scope.FileUpload(content="flask==2.0.1")
        with self.assertRaises(HTTPException) as ctx:
            scope.analyze_vulnerabilities(payload)
        self.assertEqual(ctx.exception.status_code, 502)
        self.assertEqual(ctx.exception.detail, "Upstream vulnerability service unavailable")

    def test_deduplicate_vulns_prefers_named_severity(self):
        raw = [
            {
                "id": "PYSEC-2023-62",
                "aliases": ["CVE-2023-30861"],
                "details": "Long details",
            },
            {
                "id": "GHSA-m2qf-hxjv-5gpq",
                "aliases": ["CVE-2023-30861"],
                "summary": "Short summary",
                "database_specific": {"severity": "HIGH"},
            },
        ]
        deduped = scanner._deduplicate_vulns(raw)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["cve_id"], "CVE-2023-30861")
        self.assertEqual(deduped[0]["severity"], "HIGH")

    def test_api_key_enforced_when_configured(self):
        with patch.dict(os.environ, {"API_KEY": "secret-token"}):
            with self.assertRaises(HTTPException) as missing:
                scope.verify_api_key(None)
            self.assertEqual(missing.exception.status_code, 401)

            with self.assertRaises(HTTPException) as wrong:
                scope.verify_api_key("wrong")
            self.assertEqual(wrong.exception.status_code, 401)

            self.assertIsNone(scope.verify_api_key("secret-token"))

    def test_rate_limit_enforced(self):
        req = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
        with patch.object(scope, "RATE_LIMIT_MAX_REQUESTS", 2):
            scope.enforce_rate_limit(req)
            scope.enforce_rate_limit(req)
            with self.assertRaises(HTTPException) as limited:
                scope.enforce_rate_limit(req)
            self.assertEqual(limited.exception.status_code, 429)


if __name__ == "__main__":
    unittest.main()
