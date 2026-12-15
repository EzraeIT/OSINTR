import threading
import time
import unittest

from osintr.analysis.feed_ideas import probe_dns_wildcard
from osintr.sources.doh import resolve_doh


class WildcardTimeoutTests(unittest.TestCase):
    def test_resolver_bloccato_timeout_duro_e_unavailable(self):
        release = threading.Event()

        def blocked(host, record_type, timeout):
            release.wait(5)
            return ["192.0.2.1"]

        messages = []
        started = time.monotonic()
        try:
            result = probe_dns_wildcard(
                "cripto-esempio.com", blocked, timeout=0.2,
                progress=messages.append,
            )
        finally:
            release.set()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        self.assertEqual(result["verdict"], "unavailable")
        self.assertIsNone(result["is_wildcard"])
        self.assertEqual(result["errors"], result["queries"])
        self.assertEqual(result["timeout_seconds_per_probe"], 0.2)
        self.assertTrue(any("timeout duro" in m for m in messages))
        self.assertTrue(any("Sonda 1/2" in m for m in messages))
        self.assertTrue(any("terminato: unavailable" in m for m in messages))

    def test_fallback_strutturato_dichiarato(self):
        def resolver(host, record_type, timeout):
            return {
                "answers": ["192.0.2.9"] if record_type == "A" else [],
                "resolver": "DNS sistema (fallback dichiarato)",
                "attempts": [
                    {"resolver": "DoH Google", "ok": False, "error": "timeout"},
                    {"resolver": "DoH Cloudflare", "ok": False, "error": "timeout"},
                    {"resolver": "DNS sistema (fallback dichiarato)", "ok": True},
                ],
            }

        result = probe_dns_wildcard("example.com", resolver, timeout=1)
        self.assertEqual(result["verdict"], "wildcard_confirmed")
        self.assertEqual(
            result["probes"][0]["resolvers_used"],
            ["DNS sistema (fallback dichiarato)"],
        )
        self.assertEqual(len(result["probes"][0]["resolver_attempts"]), 9)

    def test_timeout_non_valido(self):
        with self.assertRaises(ValueError):
            probe_dns_wildcard("example.com", lambda h, t, to: [], timeout=0)


class FakeResponse:
    def __init__(self, payload):
        self.status_code = 200
        self._payload = payload
        self.text = ""

    def json(self):
        return self._payload


class FakeHttp:
    def __init__(self, payload):
        self.payload = payload

    def get(self, url, headers=None):
        return FakeResponse(self.payload)


class DohDefinitiveTests(unittest.TestCase):
    def test_nxdomain_definitivo(self):
        result = resolve_doh(
            "osintr-wc-inesistente.example.com", "A",
            http=FakeHttp({"Status": 3}), provider="Google",
        )
        self.assertTrue(result.definitive)
        self.assertIn("NXDOMAIN", result.error)

    def test_nessun_record_definitivo(self):
        result = resolve_doh(
            "example.com", "AAAA", http=FakeHttp({"Status": 0, "Answer": []}),
            provider="Google",
        )
        self.assertTrue(result.definitive)

    def test_cname_non_scartato(self):
        payload = {
            "Status": 0,
            "Answer": [{"type": 5, "data": "target.example.net."}],
        }
        result = resolve_doh(
            "www.example.com", "CNAME", http=FakeHttp(payload),
            provider="Google",
        )
        self.assertEqual(result.addresses, ["target.example.net"])
        self.assertFalse(result.error)


if __name__ == "__main__":
    unittest.main()
