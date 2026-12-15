"""Test bundle prove + cache/concorrenza/resume + URL storici/JS (v0.9.0).

Nessuna rete: HTTP fittizio. Segreti fixture inventati: devono non
comparire MAI in chiaro in nessun output.
"""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from osintr.analysis.concurrency import clamp_workers, map_ordered
from osintr.analysis.evidence import create_evidence_bundle, verify_evidence_bundle
from osintr.sources.cache import CachedHttpClient, HttpCache
from osintr.sources.historical import historical_urls
from osintr.sources.http_client import HttpResponse
from osintr.sources.js_crawl import find_secrets, js_analysis
from osintr.use_cases.pivot import PivotConfig, PivotEngine, entity_key

FAKE_SECRET = "sk_" + "live_FIXTURESECRET0123456789abcd"
FAKE_GENERIC = "FIXTUREgenericSecretValue0123456789"


class FakeHttp:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, headers=None, params=None):
        self.calls.append(url)
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                return response(url) if callable(response) else response
        return HttpResponse(url=url, status=404, headers={}, body=b"")

    def request(self, url, method="GET", headers=None, data=None):
        return self.get(url, headers=headers)

    def post(self, url, data=None, headers=None, params=None):
        return HttpResponse(url=url, status=200, headers={}, body=b"{}")


def resp(url, body, status=200, headers=None):
    if isinstance(body, str):
        body = body.encode()
    return HttpResponse(url=url, status=status, headers=headers or {}, body=body)


class TestSecretRedaction(unittest.TestCase):
    def test_secret_never_in_clear(self):
        text = f'const k="{FAKE_SECRET}"; const api_key="{FAKE_GENERIC}";'
        found = find_secrets(text, source_url="https://esempio.com/app.js")
        self.assertEqual(len(found), 2)
        blob = json.dumps(found)
        self.assertNotIn(FAKE_SECRET, blob)
        self.assertNotIn(FAKE_GENERIC, blob)
        for item in found:
            self.assertIn("sha256", item)
            self.assertIn("…", item["masked"])

    def test_publishable_not_exposed(self):
        text = 'const pk="' + "pk_" + 'live_FIXTUREpublishable0123456789";'
        found = find_secrets(text, source_url="https://esempio.com/")
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["publishable_by_design"])

    def test_placeholder_ignored(self):
        text = 'const api_key="your_api_key_example_placeholder_123";'
        self.assertEqual(find_secrets(text, source_url="x"), [])


class TestJsAnalysis(unittest.TestCase):
    def test_endpoints_and_redacted_secret(self):
        html = (
            '<html><script src="/static/app.js"></script>'
            '<script src="https://cdn.altro.com/lib.js"></script></html>'
        )
        js = (
            f'fetch("/api/v1/wallet/deposit"); const k="{FAKE_SECRET}";'
            ' const e="contatti@esempio.com";'
            ' const w="0x' + "a" * 40 + '";'
        )
        http = FakeHttp(
            {
                "https://esempio.com/static/app.js": lambda u: resp(u, js),
                "https://esempio.com": lambda u: resp(u, html),
            }
        )
        result = js_analysis(http, "esempio.com", workers=2)
        data = result.data
        self.assertEqual(data["scripts_analyzed"], 1)  # CDN esterno escluso
        self.assertIn("/api/v1/wallet/deposit", data["endpoints"])
        self.assertEqual(data["exposed_secret_count"], 1)
        self.assertNotIn(FAKE_SECRET, json.dumps(data))


class TestHistoricalUrls(unittest.TestCase):
    def test_merge_dedupe_sensitive(self):
        wayback = json.dumps(
            [
                ["timestamp", "original", "statuscode", "mimetype"],
                ["20240101000000", "https://esempio.com/login", "200", "text/html"],
                ["20240201000000", "https://esempio.com/backup.sql", "200", "text/plain"],
            ]
        )
        collinfo = json.dumps(
            [{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-01-index"}]
        )
        cc = json.dumps(
            {
                "url": "https://esempio.com/login",
                "timestamp": "20240301000000",
                "status": "200",
                "mime": "text/html",
            }
        )
        http = FakeHttp(
            {
                "https://web.archive.org": lambda u: resp(u, wayback),
                "https://index.commoncrawl.org/collinfo.json": lambda u: resp(u, collinfo),
                "https://index.commoncrawl.org/CC-MAIN": lambda u: resp(u, cc),
                "https://urlscan.io": lambda u: resp(u, '{"results": []}'),
            }
        )
        result = historical_urls(http, "esempio.com", workers=4)
        data = result.data
        self.assertEqual(data["count"], 2)
        login = [e for e in data["urls"] if e["url"].endswith("/login")][0]
        self.assertEqual(sorted(login["sources"]), ["commoncrawl", "wayback"])
        self.assertEqual(login["first_seen"], "2024-01-01")
        self.assertEqual(len(data["sensitive_paths"]), 1)
        # OTX senza chiave: nota esplicita, non errore bloccante.
        self.assertTrue(any("OTX" in n for n in data["sources_notes"]))


class TestCache(unittest.TestCase):
    def test_hit_and_no_secrets_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "cache.db")
            inner = FakeHttp(
                {
                    "https://api.esempio.com/data": lambda u: resp(
                        u, '{"ok": true}', headers={"Set-Cookie": "sid=SEGRETISSIMO"}
                    )
                }
            )
            client = CachedHttpClient(inner=inner, cache=cache, mode="on")
            first = client.get("https://api.esempio.com/data")
            second = client.get("https://api.esempio.com/data")
            self.assertEqual(first.status, 200)
            self.assertEqual(second.status, 200)
            self.assertEqual(len(inner.calls), 1)  # secondo = hit
            self.assertEqual(cache.stats.hits, 1)
            # URL con chiave in query: mai in cache.
            client.get("https://api.esempio.com/data?api_key=CHIAVESEGRETA")
            client.get("https://api.esempio.com/data?api_key=CHIAVESEGRETA")
            self.assertEqual(len(inner.calls), 3)
            raw = (Path(tmp) / "cache.db").read_bytes()
            self.assertNotIn(b"CHIAVESEGRETA", raw)
            self.assertNotIn(b"SEGRETISSIMO", raw)
            cache.close()

    def test_ttl_expired_is_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "cache.db")
            cache.put(
                "GET",
                "https://api.esempio.com/x",
                resp("https://api.esempio.com/x", "ciao"),
            )
            # Forza scadenza.
            cache._conn.execute("UPDATE http_cache SET stored_at = ?", (time.time() - 999999,))
            cache._conn.commit()
            self.assertIsNone(cache.get("GET", "https://api.esempio.com/x"))
            cache.close()

    def test_refresh_bypasses_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "cache.db")
            inner = FakeHttp(
                {"https://api.esempio.com/d": lambda u: resp(u, "v1")}
            )
            CachedHttpClient(inner=inner, cache=cache).get("https://api.esempio.com/d")
            refresh = CachedHttpClient(inner=inner, cache=cache, mode="refresh")
            refresh.get("https://api.esempio.com/d")
            self.assertEqual(len(inner.calls), 2)
            cache.close()


class TestConcurrency(unittest.TestCase):
    def test_ordered_and_clamped(self):
        self.assertEqual(map_ordered(lambda x: x * 2, [1, 2, 3], workers=3), [2, 4, 6])
        self.assertEqual(clamp_workers(999), 16)
        self.assertEqual(clamp_workers(0), 1)


class TestEvidenceBundle(unittest.TestCase):
    def test_create_verify_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = "<html><body>sito campione</body></html>"
            http = FakeHttp(
                {
                    "https://esempio.com": lambda u: resp(
                        u,
                        html,
                        headers={
                            "Server": "nginx",
                            "Set-Cookie": "sid=SEGRETISSIMO",
                        },
                    )
                }
            )
            bundle = create_evidence_bundle(
                http, "esempio.com", tmp, case_ref="CASO-1", analyst="Analista"
            )
            bundle_dir = Path(bundle["bundle_dir"])
            self.assertTrue((bundle_dir / "homepage.html").is_file())
            self.assertTrue((bundle_dir / "manifest.json").is_file())
            blob = (bundle_dir / "manifest.json").read_text()
            self.assertNotIn("SEGRETISSIMO", blob)
            self.assertIn("assente", bundle["screenshot"])
            check = verify_evidence_bundle(bundle_dir)
            self.assertTrue(check["ok"], check)
            # Manomissione: hash deve accorgersene.
            (bundle_dir / "homepage.html").write_text("manomesso")
            check = verify_evidence_bundle(bundle_dir)
            self.assertFalse(check["ok"])
            self.assertTrue(any("manomesso" in p for p in check["problems"]))


class TestPivotResumeWorkers(unittest.TestCase):
    def test_resume_skips_completed_and_parallel_batch(self):
        calls = []

        def scanner(value, entity_type):
            calls.append(value)
            if value == "esempio.com":
                return {
                    "target": value,
                    "type": "domain",
                    "verdict": {"verdict": "DA VERIFICARE", "score": 5},
                    "http_fingerprint": {"emails_found": ["info@esempio.com"]},
                }
            return {
                "target": value,
                "type": entity_type,
                "verdict": {"verdict": "DA VERIFICARE", "score": 0},
            }

        engine = PivotEngine(
            scanner=scanner,
            config=PivotConfig(depth=1, max_targets=10, workers=4),
        )
        result = engine.run(["esempio.com"])
        self.assertGreaterEqual(result["stats"]["scanned_ok"], 2)
        self.assertIn("esempio.com", calls)

        # Resume: seed gia' completato non si riscansiona, figli estratti.
        calls.clear()
        resume = {
            entity_key("domain", "esempio.com"): {
                "target": "esempio.com",
                "type": "domain",
                "verdict": {"verdict": "DA VERIFICARE", "score": 5},
                "http_fingerprint": {"emails_found": ["info@esempio.com"]},
            }
        }
        engine2 = PivotEngine(
            scanner=scanner,
            config=PivotConfig(depth=1, max_targets=10, workers=4),
            resume_reports=resume,
        )
        result2 = engine2.run(["esempio.com"])
        self.assertNotIn("esempio.com", calls)
        resumed_nodes = [n for n in result2["nodes"] if n.get("resumed")]
        self.assertEqual(len(resumed_nodes), 1)
        self.assertGreaterEqual(result2["stats"]["scanned_ok"], 2)


if __name__ == "__main__":
    unittest.main()
