"""Test offline (unittest, stdlib, nessun network) per urlscan.io e GreyNoise.

Chiavi usate qui sono stringhe fittizie ("TEST-KEY-NON-REALE") e HTTP e'
sempre fittizio (FakeHttp): nessuna richiesta reale verso i provider e
nessun dato personale. Forme delle risposte modellate su quelle reali
verificate: ricerca urlscan.io ``GET /api/v1/search/?q=page.domain:...``
e community GreyNoise ``GET /v3/community/8.8.8.8`` (noise:false).
"""

from __future__ import annotations

import unittest

from osintr.infrastructure.network import (
    GreyNoiseResult,
    greynoise_check,
    greynoise_community,
    parse_greynoise_response,
)
from osintr.sources.urlscan import (
    UrlscanConfig,
    UrlscanSources,
    urlscan_result,
    urlscan_scan,
    urlscan_search,
)
from osintr.testing.fakes import FakeHttp

FAKE_KEY = "TEST-KEY-NON-REALE"

SEARCH_PREFIX = "https://urlscan.io/api/v1/search/"
SCAN_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/11111111-2222-3333-4444-555555555555/"

SEARCH_PAYLOAD = {
    "total": 2,
    "took": 12,
    "has_more": False,
    "results": [
        {
            "_id": "11111111-2222-3333-4444-555555555555",
            "task": {
                "uuid": "11111111-2222-3333-4444-555555555555",
                "url": "https://example.com/",
                "time": "2026-12-01T10:00:00.000Z",
                "visibility": "public",
            },
            "page": {
                "url": "https://example.com/",
                "domain": "example.com",
                "country": "US",
                "server": "ExampleServer",
                "ip": "93.184.216.34",
                "asn": "AS15133",
                "asnname": "EDGECAST",
            },
            "verdicts": {
                "overall": {"malicious": False, "score": 0, "categories": [], "tags": []},
                "urlscan": {"malicious": False, "score": 0, "categories": [], "tags": []},
            },
            "screenshot": "https://urlscan.io/screenshots/11111111-2222-3333-4444-555555555555.png",
            "result": RESULT_URL,
        },
        {
            "_id": "22222222-3333-4444-5555-666666666666",
            "task": {
                "uuid": "22222222-3333-4444-5555-666666666666",
                "url": "http://example.com/phishing",
                "time": "2026-12-02T10:00:00.000Z",
                "visibility": "public",
            },
            "page": {
                "url": "http://example.com/phishing",
                "domain": "example.com",
                "country": "US",
                "ip": "93.184.216.34",
            },
            "verdicts": {
                "overall": {"malicious": True, "score": 100, "categories": ["phishing"], "tags": ["phishing"]},
                "urlscan": {"malicious": True, "score": 100, "categories": ["phishing"], "tags": []},
            },
            "screenshot": "https://urlscan.io/screenshots/22222222-3333-4444-5555-666666666666.png",
            "result": "https://urlscan.io/api/v1/result/22222222-3333-4444-5555-666666666666/",
        },
    ],
}

SCAN_RESULT_PAYLOAD = {
    "task": {
        "uuid": "11111111-2222-3333-4444-555555555555",
        "url": "https://example.com/",
        "time": "2026-12-01T10:00:00.000Z",
    },
    "page": {
        "url": "https://example.com/",
        "domain": "example.com",
        "country": "US",
        "ip": "93.184.216.34",
        "server": "ExampleServer",
    },
    "verdicts": {
        "overall": {"malicious": True, "score": 85, "categories": ["phishing"], "tags": ["phishing"]},
        "urlscan": {"malicious": True, "score": 85, "categories": ["phishing"], "tags": []},
    },
    "screenshot": "https://urlscan.io/screenshots/11111111-2222-3333-4444-555555555555.png",
    "dom": "https://urlscan.io/dom/11111111-2222-3333-4444-555555555555/",
    "result": "https://urlscan.io/result/11111111-2222-3333-4444-555555555555/",
    "lists": {
        "ips": ["93.184.216.34", "151.101.1.69"],
        "domains": ["example.com", "cdn.example.net", "tracker.example.org"],
        "urls": ["https://example.com/", "https://cdn.example.net/x.js"],
    },
    "data": {
        "requests": [
            {"request": {"url": "https://example.com/"}},
            {"request": {"url": "https://cdn.example.net/x.js"}},
        ],
        "cookies": [{"name": "sessione"}],
    },
}

GREYNOISE_NOISE_PAYLOAD = {
    "ip": "45.33.32.156",
    "noise": True,
    "riot": False,
    "classification": "malicious",
    "name": "Scanner noto (fittizio)",
    "link": "https://viz.greynoise.io/ip/45.33.32.156",
    "last_seen": "2026-12-01",
    "message": "Success",
}

GREYNOISE_RIOT_PAYLOAD = {
    "ip": "8.8.8.8",
    "noise": False,
    "riot": True,
    "classification": "benign",
    "name": "Google Public DNS",
    "link": "https://viz.greynoise.io/riot/8.8.8.8",
    "last_seen": "2026-12-01",
    "message": "Success",
}

GREYNOISE_QUIET_PAYLOAD = {
    "ip": "93.184.216.34",
    "noise": False,
    "riot": False,
    "classification": "unknown",
    "name": "Unknown",
    "link": "https://viz.greynoise.io/ip/93.184.216.34",
    "last_seen": "2026-11-30",
    "message": "Success",
}


def _urlscan(http: FakeHttp, **kwargs) -> UrlscanSources:
    return UrlscanSources(http, UrlscanConfig(**kwargs))


class TestUrlscanSearch(unittest.TestCase):
    def test_success_parses_screenshot_and_verdict(self):
        http = FakeHttp()
        http.add(SEARCH_PREFIX, SEARCH_PAYLOAD, exact=False)
        res = urlscan_search(http, "example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["domain"], "example.com")
        self.assertEqual(res.data["total"], 2)
        self.assertEqual(res.data["count"], 2)
        self.assertEqual(res.data["malicious_count"], 1)
        self.assertEqual(res.data["verdict"], "malevolo")
        first = res.data["results"][0]
        self.assertEqual(first["uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(
            first["screenshot"],
            "https://urlscan.io/screenshots/11111111-2222-3333-4444-555555555555.png",
        )
        self.assertEqual(first["verdict"], "pulito")
        self.assertEqual(first["ip"], "93.184.216.34")
        self.assertIn("screenshots", res.data)
        self.assertEqual(len(res.data["screenshots"]), 2)
        self.assertTrue(any("example.com" in c for c in http.calls))
        # La ricerca e' keyless: nessuna chiave negli header registrati
        # (FakeHttp non registra header, ma la chiamata parte senza chiave
        # per costruzione: lo conferma l'assenza di API-Key nel client).

    def test_search_needs_no_key(self):
        http = FakeHttp()
        http.add(SEARCH_PREFIX, {"total": 0, "results": []}, exact=False)
        res = _urlscan(http).search("example.com")
        self.assertTrue(res.ok)
        self.assertEqual(res.data["count"], 0)
        self.assertEqual(res.data["verdict"], "sconosciuto")
        self.assertIn("Nessuna scansione pubblica", res.data["spiegazione"])

    def test_search_invalid_domain_no_http_call(self):
        http = FakeHttp()
        res = urlscan_search(http, "non un dominio!!")
        self.assertEqual(res.status.status, "error")
        self.assertIn("dominio non valido", res.status.error or "")
        self.assertEqual(http.calls, [])

    def test_search_429_is_italian_rate_limit(self):
        http = FakeHttp()
        http.add(SEARCH_PREFIX, {"message": "rate limit"}, status=429, exact=False)
        res = urlscan_search(http, "example.com")
        self.assertEqual(res.status.status, "error")
        self.assertIn("429", res.status.error or "")
        self.assertIn("Limite di richieste", res.status.error or "")

    def test_search_503_is_italian_temporary(self):
        http = FakeHttp()
        http.add(SEARCH_PREFIX, {"message": "bad gateway"}, status=503, exact=False)
        res = urlscan_search(http, "example.com")
        self.assertEqual(res.status.status, "error")
        self.assertIn("temporaneo", res.status.error or "")
        self.assertIn("urlscan.io", res.status.error or "")

    def test_search_401_is_italian(self):
        http = FakeHttp()
        http.add(SEARCH_PREFIX, {"message": "unauthorized"}, status=401, exact=False)
        res = urlscan_search(http, "example.com")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Chiave API non valida", res.status.error or "")


class TestUrlscanScan(unittest.TestCase):
    def test_scan_with_key_submits(self):
        http = FakeHttp()
        http.add(
            SCAN_URL,
            {
                "uuid": "11111111-2222-3333-4444-555555555555",
                "api": RESULT_URL,
                "result": "https://urlscan.io/result/11111111-2222-3333-4444-555555555555/",
                "visibility": "unlisted",
            },
        )
        res = urlscan_scan(http, "https://example.com/", api_key=FAKE_KEY)
        self.assertTrue(res.ok)
        self.assertEqual(res.data["uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(res.data["api_url"], RESULT_URL)
        self.assertTrue(any(c.startswith("POST " + SCAN_URL) for c in http.calls))

    def test_scan_without_key_is_skipped_no_http_call(self):
        http = FakeHttp()
        res = urlscan_scan(http, "https://example.com/")
        self.assertEqual(res.status.status, "skipped")
        self.assertIn("serve la chiave", res.status.reason or "")
        self.assertIn("URLSCAN_API_KEY", res.status.reason or "")
        self.assertEqual(http.calls, [])

    def test_scan_without_key_class_method_too(self):
        http = FakeHttp()
        res = _urlscan(http).scan("https://example.com/")
        self.assertEqual(res.status.status, "skipped")
        self.assertEqual(http.calls, [])

    def test_scan_401_is_italian(self):
        http = FakeHttp()
        http.add(SCAN_URL, {"message": "invalid API key"}, status=401)
        res = urlscan_scan(http, "https://example.com/", api_key=FAKE_KEY)
        self.assertEqual(res.status.status, "error")
        self.assertIn("Chiave API non valida", res.status.error or "")
        self.assertIn("401", res.status.error or "")

    def test_scan_invalid_url_no_http_call(self):
        http = FakeHttp()
        res = urlscan_scan(http, "ftp://example.com/", api_key=FAKE_KEY)
        self.assertEqual(res.status.status, "error")
        self.assertIn("url non valido", res.status.error or "")
        self.assertEqual(http.calls, [])

    def test_result_ready_parses_dom_and_contacted_domains(self):
        http = FakeHttp()
        http.add(RESULT_URL, SCAN_RESULT_PAYLOAD)
        res = urlscan_result(http, "11111111-2222-3333-4444-555555555555")
        self.assertTrue(res.ok)
        self.assertTrue(res.data["ready"])
        self.assertEqual(res.data["verdict"], "malevolo")
        self.assertEqual(res.data["verdict_score"], 85)
        self.assertEqual(
            res.data["dom_url"],
            "https://urlscan.io/dom/11111111-2222-3333-4444-555555555555/",
        )
        self.assertIn("cdn.example.net", res.data["contacted_domains"])
        self.assertIn("tracker.example.org", res.data["contacted_domains"])
        self.assertEqual(res.data["contacted_domains_count"], 3)
        self.assertEqual(res.data["requests_count"], 2)
        self.assertIn("malevolo", res.data["spiegazione"])

    def test_result_not_ready_404_is_ok_not_error(self):
        http = FakeHttp()
        http.add(RESULT_URL, {"message": "not found"}, status=404)
        res = urlscan_result(http, "11111111-2222-3333-4444-555555555555")
        self.assertTrue(res.ok)
        self.assertFalse(res.data["ready"])
        self.assertIn("non ancora pronta", res.data["spiegazione"])

    def test_result_invalid_uuid_no_http_call(self):
        http = FakeHttp()
        res = urlscan_result(http, "non-un-uuid")
        self.assertEqual(res.status.status, "error")
        self.assertIn("uuid non valido", res.status.error or "")
        self.assertEqual(http.calls, [])

    def test_result_401_is_italian(self):
        http = FakeHttp()
        http.add(RESULT_URL, {"message": "unauthorized"}, status=401)
        res = urlscan_result(http, "11111111-2222-3333-4444-555555555555")
        self.assertEqual(res.status.status, "error")
        self.assertIn("Chiave API non valida", res.status.error or "")


class TestGreyNoise(unittest.TestCase):
    def _http_with(self, ip: str, payload: dict, status: int = 200) -> FakeHttp:
        http = FakeHttp()
        http.add(f"https://api.greynoise.io/v3/community/{ip}", payload, status=status)
        return http

    def test_noise_true_malicious_scanner(self):
        http = self._http_with("45.33.32.156", GREYNOISE_NOISE_PAYLOAD)
        res = greynoise_check("45.33.32.156", http)
        self.assertIsInstance(res, GreyNoiseResult)
        self.assertTrue(res.ok)
        self.assertTrue(res.noise)
        self.assertFalse(res.riot)
        self.assertEqual(res.classification, "malicious")
        self.assertEqual(res.classification_it, "malevolo")
        self.assertIn("rumore di massa", res.spiegazione)
        self.assertTrue(res.seen)

    def test_noise_false_riot_benign_dns(self):
        http = self._http_with("8.8.8.8", GREYNOISE_RIOT_PAYLOAD)
        res = greynoise_check("8.8.8.8", http)
        self.assertTrue(res.ok)
        self.assertFalse(res.noise)
        self.assertTrue(res.riot)
        self.assertEqual(res.classification_it, "benigno")
        self.assertIn("NON è rumore di massa", res.spiegazione)
        self.assertIn("RIOT", res.spiegazione)

    def test_noise_false_not_riot_quiet_ip(self):
        http = self._http_with("93.184.216.34", GREYNOISE_QUIET_PAYLOAD)
        res = greynoise_check("93.184.216.34", http)
        self.assertTrue(res.ok)
        self.assertFalse(res.noise)
        self.assertFalse(res.riot)
        self.assertIn("NON è rumore di massa", res.spiegazione)

    def test_with_key_marks_authenticated(self):
        http = self._http_with("8.8.8.8", GREYNOISE_RIOT_PAYLOAD)
        res = greynoise_check("8.8.8.8", http, api_key=FAKE_KEY)
        self.assertTrue(res.ok)
        self.assertTrue(res.authenticated)

    def test_community_alias(self):
        http = self._http_with("8.8.8.8", GREYNOISE_RIOT_PAYLOAD)
        res = greynoise_community("8.8.8.8", http)
        self.assertFalse(res.noise)

    def test_not_observed_404_is_not_noise(self):
        http = self._http_with("1.2.3.4", {"message": "IP not observed"}, status=404)
        res = greynoise_check("1.2.3.4", http)
        self.assertTrue(res.ok)
        self.assertFalse(res.noise)
        self.assertFalse(res.seen)
        self.assertIn("non è osservato", res.spiegazione)

    def test_invalid_ip_no_http_call_no_traceback(self):
        http = FakeHttp()
        res = greynoise_check("non-un-ip", http)
        self.assertFalse(res.ok)
        self.assertIn("IP non valido", res.error or "")
        self.assertEqual(http.calls, [])

    def test_private_ip_no_http_call(self):
        http = FakeHttp()
        res = greynoise_check("192.168.1.1", http)
        self.assertFalse(res.ok)
        self.assertIn("IP non valido", res.error or "")
        self.assertEqual(http.calls, [])

    def test_no_http_client_is_error_not_traceback(self):
        res = greynoise_check("8.8.8.8", None)
        self.assertFalse(res.ok)
        self.assertIn("Client HTTP non fornito", res.error or "")

    def test_401_is_italian(self):
        http = self._http_with("8.8.8.8", {"message": "unauthorized"}, status=401)
        res = greynoise_check("8.8.8.8", http, api_key=FAKE_KEY)
        self.assertFalse(res.ok)
        self.assertIn("Chiave API non valida", res.error or "")
        self.assertIn("401", res.error or "")

    def test_429_mentions_daily_limit(self):
        http = self._http_with("8.8.8.8", {"message": "rate limit"}, status=429)
        res = greynoise_check("8.8.8.8", http)
        self.assertFalse(res.ok)
        self.assertIn("429", res.error or "")
        self.assertIn("10 ricerche al giorno", res.error or "")

    def test_500_is_italian_temporary(self):
        http = self._http_with("8.8.8.8", {"message": "error"}, status=500)
        res = greynoise_check("8.8.8.8", http)
        self.assertFalse(res.ok)
        self.assertIn("temporaneo", res.error or "")

    def test_network_status_zero_is_italian(self):
        http = self._http_with("8.8.8.8", {}, status=0)
        res = greynoise_check("8.8.8.8", http)
        self.assertFalse(res.ok)
        self.assertIn("non è raggiungibile", res.error or "")

    def test_parse_response_direct(self):
        res = parse_greynoise_response("8.8.8.8", GREYNOISE_RIOT_PAYLOAD)
        self.assertEqual(res.ip, "8.8.8.8")
        self.assertFalse(res.noise)
        self.assertEqual(res.name, "Google Public DNS")
        self.assertEqual(
            res.to_dict()["source"], "greynoise"
        )
        with self.assertRaises(ValueError):
            parse_greynoise_response("non-un-ip", GREYNOISE_RIOT_PAYLOAD)


if __name__ == "__main__":
    unittest.main()
