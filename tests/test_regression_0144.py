import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from osintr.analysis.evidence import create_evidence_bundle, verify_evidence_bundle
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources.archived_homepage import archived_homepage
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs

HTML = (
    '<html><head><meta name="robots" content="noindex,nofollow"></head>'
    '<body>Area clienti: arbitraggio crypto, rendimento garantito. '
    'Bitcoin USDT piattaforma di trading</body></html>'
)
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)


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


class Http:
    """Diretto timeout; Wayback snapshot configurabile."""

    def __init__(self, timestamp="20260828094206", snapshot=True):
        self.urls = []
        self.timestamp = timestamp
        self.snapshot = snapshot

    def get(self, url, headers=None, params=None):
        self.urls.append(url)
        if "archive.org/wayback/available" in url:
            if not self.snapshot:
                return Resp(200, json.dumps({"archived_snapshots": {}}), url)
            payload = {"archived_snapshots": {"closest": {
                "available": True,
                "url": f"http://web.archive.org/web/{self.timestamp}/https://esempio.com/",
                "timestamp": self.timestamp, "status": "200",
            }}}
            return Resp(200, json.dumps(payload), url)
        if "web.archive.org/web/" in url:
            return Resp(200, HTML, url)
        if "urlscan.io/api/v1/search" in url:
            return Resp(200, json.dumps({"results": [], "total": 0}), url)
        if "esempio.com" in url:
            return Resp(0, "", url)
        return Resp(404, "", url)

    def post(self, url, data=None, headers=None, params=None, json=None):
        return Resp(404, "", url)


class R0144(unittest.TestCase):
    def test_direct_fail_wayback_red_flags_peso_ridotto(self):
        result = archived_homepage(Http(), "esempio.com", now=NOW)
        self.assertEqual(result.status.status, "ok")
        data = result.data
        self.assertEqual(data["source"], "wayback")
        self.assertEqual(data["snapshot_date"], "2026-08-28")
        self.assertGreater(data["age_days"], 90)
        self.assertTrue(data["content_red_flags"]["crypto_arbitrage"])
        self.assertIn("NON prova il contenuto attuale", data["_note"])
        report = {
            "target": "esempio.com", "type": "domain",
            "archived_homepage": data,
            "regulators": {"authorized_casp": [], "non_compliant": []},
            "source_status": {"http_fingerprint": {"status": "error"},
                              "archived_homepage": {"status": "ok"}},
            "errors": [{"source": "http_fingerprint", "message": "timeout"}],
        }
        verdict = compute_verdict(report)
        codes = {s["code"]: s["points"] for s in verdict["signals"]}
        self.assertIn("findings", codes)
        self.assertEqual(codes["casp_absent_archived_client_services"], 10)
        # Red flag archiviate: meno dei 28 punti diretti.
        self.assertLess(codes["findings"], 28)
        self.assertTrue(any("snapshot archiviato" in r for r in verdict["reasons"]))

    def test_snapshot_vecchio_pesa_meno(self):
        recent = archived_homepage(Http("20261201000000"), "esempio.com", now=NOW).data
        old = archived_homepage(Http("20200101000000"), "esempio.com", now=NOW).data

        def points(data):
            v = compute_verdict({
                "target": "esempio.com", "type": "domain",
                "archived_homepage": data,
                "source_status": {"archived_homepage": {"status": "ok"}},
            })
            return {s["code"]: s["points"] for s in v["signals"]}["findings"]

        self.assertLess(points(old), points(recent))
        self.assertGreater(old["age_days"], 2000)

    def test_nessun_snapshot_dichiarato(self):
        result = archived_homepage(Http(snapshot=False), "esempio.com", now=NOW)
        self.assertEqual(result.status.status, "error")
        self.assertFalse(result.data["available"])
        self.assertIn("non pulito", result.data["_note"])

    def test_scanner_chiama_fallback_e_bundle(self):
        http = Http()
        services = ScannerServices(
            infrastructure=InfrastructureSources(http=http, config=InfrastructureConfig(), **hermetic_infrastructure_kwargs()),
            http=http,
        )
        out = DomainScanner(services).scan(
            Target(raw="esempio.com", normalized="esempio.com",
                   target_type=TargetType.DOMAIN)
        )
        self.assertTrue(out["archived_homepage"]["available"])
        self.assertEqual(out["source_status"]["archived_homepage"]["status"], "ok")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = create_evidence_bundle(
                http, "esempio.com", tmp, archived_homepage=out["archived_homepage"]
            )
            names = {f["file"] for f in bundle["files"]}
            self.assertIn("archived_homepage.html", names)
            self.assertIn("archived_homepage.json", names)
            manifest = json.loads(Path(bundle["manifest"]).read_text())
            self.assertEqual(manifest["archived_homepage"]["source"], "wayback")
            self.assertTrue(manifest["archived_homepage"]["html_sha256_in_bundle"])
            self.assertTrue(verify_evidence_bundle(bundle["bundle_dir"])["ok"])


if __name__ == "__main__":
    unittest.main()
