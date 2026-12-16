"""Regressioni v0.18.17: SSRF, segreti, prestazioni. Solo sintetici."""
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.graph_model import redact_obj, redact_text
from osintr.sources import http_client as hc
from osintr.sources.cache import CachedHttpClient, HttpCache, redact_headers
from osintr.sources.http_client import HttpClientAdapter, HttpResponse, HttpSecurityError


class SecurityPerfTests(unittest.TestCase):
    def test_redirect_strips_credentials_cross_origin_and_downgrade(self):
        headers = {"Authorization": "Bearer sintetico", "X-Api-Key": "sintetica", "Accept": "application/json"}
        out = hc._headers_for_redirect(headers, "https://api.example.test/a", "https://altro.example.test/b")
        self.assertEqual(out, {"Accept": "application/json"})
        out = hc._headers_for_redirect(headers, "https://api.example.test/a", "http://api.example.test/b")
        self.assertNotIn("Authorization", out)
        same = hc._headers_for_redirect(headers, "https://api.example.test/a", "https://api.example.test/b")
        self.assertEqual(same, headers)

    def test_noncanonical_numeric_and_embedded_private_ip_rejected(self):
        for url in ("http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/"):
            with self.assertRaises(HttpSecurityError):
                hc._url_parts(url)
        for ip in ("::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::"):
            with self.assertRaises(HttpSecurityError):
                hc._public_ip(ip)
        self.assertEqual(str(hc._public_ip("8.8.8.8")), "8.8.8.8")

    def test_cache_never_stores_sensitive_headers_or_signed_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = HttpCache(Path(tmp) / "c.db")
            resp = HttpResponse("https://example.test/?X-Amz-Signature=sintetica", 200, {"x-goog-api-key": "sintetica"}, b"ok")
            self.assertFalse(cache.put("GET", "https://example.test/", resp))
            self.assertEqual(redact_headers(resp.headers)["x-goog-api-key"], "[redatto]")
            seen = []
            class Inner:
                def request(self, url, method="GET", headers=None, data=None):
                    seen.append(url)
                    return HttpResponse(url, 200, {}, b"ok")
            client = CachedHttpClient(Inner(), cache)
            client.request("https://example.test/a", headers={"X-Goog-Api-Key": "sintetica"})
            client.request("https://example.test/a", headers={"X-Goog-Api-Key": "sintetica"})
            self.assertEqual(len(seen), 2)
            cache.close()

    def test_redaction_covers_urls_json_cookie_and_basic(self):
        secret = "valore-sintetico-lungo"
        text = redact_text(f"https://example.test/?api_key={secret}&x=1 {{\"password\": \"{secret}\"}} Cookie: session={secret} Basic c2ludGV0aWNv")
        self.assertNotIn(secret, text)
        self.assertNotIn("c2ludGV0aWNv", text)
        obj = redact_obj({"x-goog-api-key": secret, "nested": {"refresh_token": secret}})
        self.assertEqual(obj, {"x-goog-api-key": "[redatto]", "nested": {"refresh_token": "[redatto]"}})

    def test_dns_cache_and_parallel_throttle(self):
        client = HttpClientAdapter(delay=0.05, retries=0)
        calls = []
        def fake_resolve(host, port):
            calls.append(host)
            return [(socket.AF_INET, "8.8.8.8")]
        with mock.patch.object(hc, "_resolve_public", fake_resolve):
            self.assertEqual(client._resolve_cached("example.test", 443), client._resolve_cached("example.test", 443))
        self.assertEqual(len(calls), 1)
        starts = []
        def hit():
            client._throttle("example.test")
            starts.append(time.monotonic())
        threads = [threading.Thread(target=hit) for _ in range(3)]
        [t.start() for t in threads]; [t.join() for t in threads]
        starts.sort()
        self.assertGreaterEqual(starts[1] - starts[0], 0.04)
        self.assertGreaterEqual(starts[2] - starts[1], 0.04)

    def test_dataset_download_uses_pinned_helper(self):
        from osintr.analysis import crypto_dataset
        with mock.patch("osintr.sources.http_client.download_https_pinned", side_effect=HttpSecurityError("bloccato sintetico")) as dl:
            with self.assertRaises(crypto_dataset.CryptoDatasetError):
                crypto_dataset.update_from_url("https://example.test/dataset.json")
        dl.assert_called_once()


if __name__ == "__main__":
    unittest.main()
