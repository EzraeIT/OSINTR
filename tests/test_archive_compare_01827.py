import json
import unittest
from datetime import datetime, timezone

from osintr.analysis.archive_compare import compare_html_snapshots
from osintr.sources.archived_homepage import archived_homepage
from osintr.sources.historical import historical_urls
from osintr.sources.http_client import HttpResponse
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs
from osintr.use_cases.scan_case import scan_findings

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
OLD_HTML = (
    "<html><head><title>Alfa Servizi</title></head><body>"
    "Area clienti e piattaforma. Contatti info@esempio.com "
    '<a href="/login">Accedi</a> <a href="https://partner.example/x">Partner</a>'
    "</body></html>"
)
NEW_HTML = (
    "<html><head><title>Beta Servizi</title></head><body>"
    "Servizi informativi rinnovati. Contatti supporto@esempio.com "
    '<a href="/prezzi">Prezzi</a> <a href="https://altro.example/y">Altro</a>'
    "</body></html>"
)


class Resp:
    def __init__(self, status=200, text="", url=""):
        self.status = status
        self.ok = status < 400
        self.text = text
        self.content = text.encode()
        self.body = text.encode()
        self.headers = {}
        self.error = "" if status else "timeout"
        self.url = url

    def json(self):
        return json.loads(self.text)


class WaybackHttp:
    def __init__(self, *, available_status=200, cdx_status=200, future=False):
        self.available_status = available_status
        self.cdx_status = cdx_status
        self.future = future
        self.urls = []

    def get(self, url, headers=None, params=None):
        self.urls.append(url)
        if "archive.org/wayback/available" in url:
            stamp = "20990101000000" if self.future else "20260101000000"
            payload = {"archived_snapshots": {"closest": {
                "available": True,
                "url": f"https://web.archive.org/web/{stamp}/https://esempio.com/",
                "timestamp": stamp,
                "status": "200",
            }}}
            return Resp(self.available_status, json.dumps(payload), url)
        if "web.archive.org/cdx" in url:
            rows = [
                ["timestamp", "original", "statuscode", "mimetype", "digest"],
                ["20200101000000", "https://esempio.com/", "200", "text/html", "AAA"],
                ["20260101000000", "https://esempio.com/", "200", "text/html", "BBB"],
                ["20260201000000", "https://altro.example/", "200", "text/html", "CCC"],
            ]
            return Resp(self.cdx_status, json.dumps(rows), url)
        if "/web/20200101000000id_/" in url:
            return Resp(200, OLD_HTML, url)
        if "/web/20260101000000id_/" in url:
            return Resp(200, NEW_HTML, url)
        if "urlscan.io/api/v1/search" in url:
            return Resp(200, '{"results": []}', url)
        return Resp(404, "", url)

    def post(self, url, data=None, headers=None, params=None, json=None):
        return Resp(404, "", url)


class ArchiveCompare01827(unittest.TestCase):
    def test_compare_content_identifiers_paths_flags(self):
        result = compare_html_snapshots(
            OLD_HTML, NEW_HTML,
            before_url="https://esempio.com/", after_url="https://esempio.com/",
        )
        self.assertEqual(result["classification"], "radicalmente_diverso")
        self.assertTrue(result["title"]["changed"])
        self.assertEqual(result["internal_paths"]["added"], ["/prezzi"])
        self.assertEqual(result["internal_paths"]["removed"], ["/login"])
        self.assertEqual(
            result["identifiers"]["emails"]["added"], ["supporto@esempio.com"]
        )
        self.assertEqual(result["red_flags"]["removed"], ["client_area"])
        self.assertNotIn("_shingles", json.dumps(result))

    def test_archived_homepage_compares_first_latest(self):
        result = archived_homepage(WaybackHttp(), "esempio.com", now=NOW)
        self.assertEqual(result.status.status, "ok")
        data = result.data
        self.assertEqual(data["archive_history"]["captures_sampled"], 2)
        self.assertEqual(data["archive_history"]["distinct_digests"], 2)
        comparison = data["content_comparison"]
        self.assertEqual(comparison["earliest_snapshot"]["snapshot_date"], "2020-01-01")
        self.assertEqual(comparison["latest_snapshot"]["snapshot_date"], "2026-01-01")
        self.assertEqual(comparison["title"]["before"], "Alfa Servizi")
        self.assertNotIn("_fingerprint_internal", data)
        self.assertNotIn("_shingles", json.dumps(data))

    def test_future_wayback_rejected_not_age_zero(self):
        result = archived_homepage(WaybackHttp(future=True), "esempio.com", now=NOW)
        self.assertEqual(result.status.status, "error")
        self.assertFalse(result.data["available"])

    def test_wayback_partial_coverage_no_absence_finding(self):
        infra = InfrastructureSources(
            http=WaybackHttp(available_status=503, cdx_status=200),
            config=InfrastructureConfig(),
            **hermetic_infrastructure_kwargs(),
        )
        result = infra.wayback("esempio.com")
        self.assertEqual(result.status.status, "degraded")
        self.assertEqual(result.data["coverage"], "partial")
        self.assertTrue(result.data["has_any_snapshot"])
        self.assertIn("_available_api_error", result.data)
        findings = scan_findings({"wayback": result.data})
        self.assertNotIn("INF_NO_WAYBACK", {f.code for f in findings})

        infra = InfrastructureSources(
            http=WaybackHttp(available_status=503, cdx_status=503),
            config=InfrastructureConfig(),
            **hermetic_infrastructure_kwargs(),
        )
        result = infra.wayback("esempio.com")
        self.assertEqual(result.status.status, "error")
        self.assertEqual(result.data["coverage"], "unavailable")
        findings = scan_findings({"wayback": result.data})
        self.assertNotIn("INF_NO_WAYBACK", {f.code for f in findings})

    def test_historical_normalization_preserves_case_redacts_query(self):
        def resp(url, body):
            return HttpResponse(url=url, status=200, headers={}, body=body.encode())

        wayback = json.dumps([
            ["timestamp", "original", "statuscode", "mimetype"],
            ["20240101000000", "HTTPS://ESEMPIO.COM:443/Login?token=segreto123&b=2&a=1#x", "200", "text/html"],
            ["20240201000000", "https://esempio.com/login?token=altro456&a=1&b=2", "404", "text/html"],
            ["20990101000000", "https://esempio.com/futuro", "200", "text/html"],
            ["20240301000000", "https://altro.example/login", "200", "text/html"],
        ])

        class Http:
            def get(self, url, headers=None, params=None):
                if "web.archive.org" in url:
                    return resp(url, wayback)
                if "collinfo" in url:
                    return resp(url, '[{"cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-01-index"}]')
                if "index.commoncrawl.org/CC" in url:
                    return resp(url, json.dumps({
                        "url": "https://esempio.com/Login?a=1&b=2&token=terzo789",
                        "timestamp": "20250101000000",
                        "status": "200",
                        "mime": "text/html",
                    }))
                return resp(url, '{"results": []}')

        result = historical_urls(Http(), "esempio.com", workers=4)
        data = result.data
        urls = {entry["url"] for entry in data["urls"]}
        # Path case-sensitive: /Login e /login restano distinti.
        self.assertEqual(len([u for u in urls if "/Login" in u or "/login" in u]), 2)
        blob = json.dumps(data)
        self.assertNotIn("segreto123", blob)
        self.assertNotIn("altro456", blob)
        self.assertNotIn("terzo789", blob)
        self.assertIn("token=REDATTO", blob)
        login = [e for e in data["urls"] if "/Login" in e["url"]][0]
        self.assertEqual(login["first_seen"], "2024-01-01")
        self.assertEqual(login["last_seen"], "2025-01-01")
        self.assertEqual(login["status"], "200")
        self.assertEqual(sorted(login["sources"]), ["commoncrawl", "wayback"])
        futuro = [e for e in data["urls"] if e["url"].endswith("/futuro")][0]
        self.assertEqual(futuro["first_seen"], "")
        self.assertFalse(any("altro.example" in u for u in urls))


if __name__ == "__main__":
    unittest.main()
