"""Regressioni salute provider/rate-limit/quota/retry (solo sintetici)."""
from __future__ import annotations

import email.utils
import time
import unittest
from unittest import mock

from osintr.sources._common import http_failure
from osintr.sources.ai_common import run_model_attempts
from osintr.sources.http_client import HttpClientAdapter, HttpResponse
from osintr.sources.provider_health import (
    ProviderHealthTracker,
    parse_quota_headers,
    parse_retry_after,
)
from osintr.sources.public_web import PublicWebSources


class TestParse(unittest.TestCase):
    def test_retry_after_delta_date_e_invalidi(self):
        self.assertEqual(parse_retry_after({"Retry-After": "12"}), 12)
        future = email.utils.formatdate(time.time() + 90, usegmt=True)
        wait = parse_retry_after({"retry-after": future})
        self.assertTrue(80 < wait <= 90)
        self.assertIsNone(parse_retry_after({"Retry-After": "nan"}))
        self.assertIsNone(parse_retry_after({"Retry-After": "mai"}))
        self.assertEqual(parse_retry_after({"Retry-After": "999999"}), 86400)

    def test_quota_headers_epoch_delta_ms(self):
        now = 1_800_000_000.0
        quota = parse_quota_headers({
            "x-ratelimit-remaining": "0",
            "x-ratelimit-limit": "50",
            "x-ratelimit-reset": str(now + 120),
        }, now=now)
        self.assertEqual(quota["quota_remaining"], 0)
        self.assertEqual(quota["quota_reset_seconds"], 120)
        quota = parse_quota_headers({
            "ratelimit-remaining": "3", "ratelimit-reset": "45",
        }, now=now)
        self.assertEqual(quota["quota_reset_seconds"], 45)
        quota = parse_quota_headers({
            "x-rate-limit-reset": str(int((now + 30) * 1000)),
        }, now=now)
        self.assertEqual(quota["quota_reset_seconds"], 30)
        self.assertEqual(parse_quota_headers({
            "x-ratelimit-remaining": "-1", "x-ratelimit-reset": "inf",
        }, now=now), {})


class TestTracker(unittest.TestCase):
    def test_cooldown_429_e_quota_zero_senza_segreti(self):
        tracker = ProviderHealthTracker()
        snap = tracker.record(
            "https://api.example.test/v1?api_key=segreto-sintetico", 429,
            {"Retry-After": "120", "x-ratelimit-remaining": "0"},
            now=100.0, wall_now=1_800_000_000.0,
        )
        self.assertEqual(snap["state"], "rate_limit")
        self.assertEqual(tracker.cooldown_remaining("api.example.test", now=160.0), 60)
        self.assertNotIn("segreto", str(tracker.snapshot(now=160.0)))

    def test_200_quota_zero_cooldown_fino_reset(self):
        tracker = ProviderHealthTracker()
        tracker.record(
            "https://api.example.test/x", 200,
            {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "90"},
            now=0.0, wall_now=1_800_000_000.0,
        )
        self.assertEqual(tracker.cooldown_remaining("api.example.test", now=30.0), 60)


def _client(**kw):
    kw.setdefault("delay", 0)
    kw.setdefault("retry_delay", 0)
    return HttpClientAdapter(**kw)


class TestHttpCooldownRetry(unittest.TestCase):
    def test_cooldown_lungo_nessuna_nuova_chiamata(self):
        client = _client(retries=0)
        calls = []

        def fake(url, method="GET", headers=None, data=None, _allow_network_retry=True):
            calls.append(url)
            return HttpResponse(url, 429, {"retry-after": "3600"}, b"")

        client._request_attempt = fake
        first = client.get("https://api.example.test/a")
        second = client.get("https://api.example.test/b")
        self.assertEqual(first.status, 429)
        self.assertEqual(second.status, 429)
        self.assertEqual(len(calls), 1)
        self.assertIn("nessuna nuova chiamata", second.error)
        self.assertEqual(client.provider_health()["api.example.test"]["state"], "rate_limit")

    def test_retry_get_transitorio_post_mai(self):
        client = _client(retries=1)
        responses = [
            HttpResponse("https://api.example.test/a", 503, {}, b""),
            HttpResponse("https://api.example.test/a", 200, {}, b"{}"),
        ]
        client._request_attempt = lambda *a, **k: responses.pop(0)
        self.assertEqual(client.get("https://api.example.test/a").status, 200)

        client = _client(retries=2)
        calls = []
        def fake_post(url, method="GET", headers=None, data=None, _allow_network_retry=True):
            calls.append(method)
            return HttpResponse(url, 503, {}, b"")
        client._request_attempt = fake_post
        self.assertEqual(client.post("https://api.example.test/a", b"{}").status, 503)
        self.assertEqual(calls, ["POST"])

    def test_429_attesa_breve_retry_lunga_no(self):
        client = _client(retries=1, max_cooldown_wait=5)
        responses = [
            HttpResponse("https://api.example.test/a", 429, {"retry-after": "0"}, b""),
            HttpResponse("https://api.example.test/a", 200, {}, b"{}"),
        ]
        client._request_attempt = lambda *a, **k: responses.pop(0)
        self.assertEqual(client.get("https://api.example.test/a").status, 200)

        client = _client(retries=1, max_cooldown_wait=5)
        calls = []
        def fake(url, method="GET", headers=None, data=None, _allow_network_retry=True):
            calls.append(url)
            return HttpResponse(url, 429, {"retry-after": "600"}, b"")
        client._request_attempt = fake
        self.assertEqual(client.get("https://api.example.test/a").status, 429)
        self.assertEqual(len(calls), 1)

    def test_parametri_nan_rifiutati(self):
        with self.assertRaises(ValueError):
            HttpClientAdapter(timeout=float("nan"))
        with self.assertRaises(ValueError):
            HttpClientAdapter(max_cooldown_wait=float("inf"))


class TestMetadataAndSources(unittest.TestCase):
    def test_http_failure_persiste_attesa_quota(self):
        response = HttpResponse(
            "https://api.example.test/x", 429,
            {"retry-after": "75", "x-ratelimit-remaining": "0"}, b"{}",
        )
        failure = http_failure("fonte_sintetica", response)
        self.assertEqual(failure.metadata["retry_after_seconds"], 75)
        self.assertEqual(failure.metadata["quota_remaining"], 0)
        self.assertIn("75 secondi", failure.status.error)

    def test_ddg_429_niente_retry_stesso_motore(self):
        calls = []

        class FakeHttp:
            def post(self, url, data=None, headers=None):
                calls.append(url)
                return HttpResponse(url, 429, {}, b"")
            def get(self, url, headers=None, params=None):
                calls.append(url)
                return HttpResponse(url, 200, {}, b"nessun risultato")

        with mock.patch("osintr.sources.public_web.time.sleep") as sleep:
            PublicWebSources(FakeHttp()).search("esempio sintetico")
        self.assertEqual(calls.count("https://html.duckduckgo.com/html/"), 1)
        sleep.assert_not_called()

    def test_ai_429_attesa_lunga_niente_secondo_giro(self):
        calls = []
        def try_model(model):
            calls.append(model)
            return (f"{model}: status 429", "retryable", None, 3600)
        run = run_model_attempts(["modello-a"], try_model, sleeper=lambda s: None)
        self.assertEqual(calls, ["modello-a"])
        self.assertIn("niente secondo giro", run.attempts[0])

    def test_ai_429_attesa_breve_rispettata(self):
        sleeps = []
        outcomes = [
            ("modello-a: status 429", "retryable", None, 7),
            ("modello-a: ok", "ok", "testo sintetico", None),
        ]
        run = run_model_attempts(
            ["modello-a"], lambda model: outcomes.pop(0),
            second_round_delay=5, sleeper=sleeps.append,
        )
        self.assertEqual(run.text, "testo sintetico")
        self.assertIn(7, sleeps)


if __name__ == "__main__":
    unittest.main()
